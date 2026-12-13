import re
import zlib
import streamlit as st

def _w_kw(stretch=True):
    """Returns container width / stretch kwargs compatible with Streamlit 1.40+ and older versions."""
    import inspect
    try:
        sig = inspect.signature(st.button)
        if 'width' in sig.parameters:
            return {'width': 'stretch' if stretch else 'content'}
    except Exception:
        pass
    return {'use_container_width': stretch}

import io
import json
import hashlib
import base64
import os
import time
import datetime

try:
    import pandas as pd
except ImportError:
    pd = None

try:
    import docx
    from docx.shared import Inches, Pt, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.oxml import parse_xml
    from docx.oxml.ns import nsdecls
    HAS_DOCX = True
except ImportError:
    HAS_DOCX = False
    docx = None

try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib import colors
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False


def _encrypt_draft_data(data_dict, password):
    data_to_encrypt = dict(data_dict)
    data_to_encrypt['_checksum'] = 'AIM_DECRYPT_VERIFIED'
    json_bytes = json.dumps(data_to_encrypt).encode('utf-8')
    salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 10000, 32)
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(json_bytes):
        h = hashlib.sha256(key + counter.to_bytes(4, 'big')).digest()
        keystream.extend(h)
        counter += 1
    encrypted_bytes = bytes([b ^ k for b, k in zip(json_bytes, keystream)])
    return {
        'encrypted': True,
        'salt': base64.b64encode(salt).decode('utf-8'),
        'ciphertext': base64.b64encode(encrypted_bytes).decode('utf-8')
    }

def _try_single_decrypt(payload, password):
    try:
        salt = base64.b64decode(payload['salt'])
        ciphertext = base64.b64decode(payload['ciphertext'])
        key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 10000, 32)
        keystream = bytearray()
        counter = 0
        while len(keystream) < len(ciphertext):
            h = hashlib.sha256(key + counter.to_bytes(4, 'big')).digest()
            keystream.extend(h)
            counter += 1
        decrypted_bytes = bytes([b ^ k for b, k in zip(ciphertext, keystream)])
        data = json.loads(decrypted_bytes.decode('utf-8'))
        if isinstance(data, dict):
            data.pop('_checksum', None)
            return data
    except Exception:
        pass
    return None

def _decrypt_draft_data(payload, password):
    if not isinstance(payload, dict) or not payload.get('encrypted'):
        return payload
    
    p_clean = password.replace('\u2019', "'").replace('\u2018', "'").replace('\u201d', '"').replace('\u201c', '"').replace('\xa0', ' ')
    strip_chars = "'\"\u2019\u2018\u201d\u201c` "
    p_no_quotes = p_clean.strip(strip_chars)
    
    candidates = [
        password, p_clean, p_no_quotes,
        password.strip(), p_clean.strip(), p_no_quotes.strip(),
        password.lower(), p_clean.lower(), p_no_quotes.lower(),
        password.upper(), p_clean.upper(), p_no_quotes.upper(),
        password.strip().lower(), p_clean.strip().lower(), p_no_quotes.strip().lower(),
        password.strip().upper(), p_clean.strip().upper(), p_no_quotes.strip().upper(),
        password.strip().capitalize(), p_clean.strip().capitalize(), p_no_quotes.strip().capitalize()
    ]
    seen = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        res = _try_single_decrypt(payload, cand)
        if res is not None:
            return res
            
    raise ValueError('Incorrect decryption password or corrupted file.')

EXCLUDED_SYSTEM_KEYS = {
    "authenticated", "ward_passcode", "txt_ward_pass_entry", "txt_new_pass_val",
    "sel_timeout_opt", "timeout_mins", "timed_out", "timeout_elapsed_mins", "last_activity_time",
    "chk_show_passwords", "txt_gen_backup_code", "txt_paste_backup_code",
    "txt_save_draft_passcode", "txt_load_draft_passcode", "txt_enc_load_passcode",
    "upl_draft_file", "upl_std_draft_file", "upl_enc_draft_file", "upl_logo",
    "_checksum"
}

def _is_system_or_widget_key(k):
    if k in EXCLUDED_SYSTEM_KEYS:
        return True
    if k.startswith("mob_editor") or k.startswith("upl_") or k.startswith("btn_") or k.startswith("chk_show_"):
        return True
    if "passcode" in k or "timeout" in k or "backup_code" in k:
        return True
    return False

def _is_continued_home_med(stat):
    s = str(stat).lower()
    if 'off' in s or 'discontinued' in s or 'kiv' in s or 'ward only' in s:
        return False
    if 'restart' in s or 'continue' in s or 'cont (' in s or 'on (' in s or 'upon discharge' in s or 'reduce' in s or 'increase' in s:
        return True
    if 'withheld' in s or 'wh' in s:
        return False
    return True

def _get_reconciled_meds_data(ss):
    home_meds_list = []
    continued_home_meds = []
    withheld_home_meds = []

    def _add_hm(chk_key, name_prefix, dose_key, stat_key, reason_key, default_dose=""):
        if ss.get(chk_key):
            dose = ss.get(dose_key, default_dose)
            stat = ss.get(stat_key, "Continue in ward and discharge")
            reason = ss.get(reason_key, "")
            m_name = f"{name_prefix} {dose}".strip()
            e_str = f"• {m_name} — [{stat}]" + (f" (Reason: {reason})" if reason else "")
            home_meds_list.append(e_str)
            if _is_continued_home_med(stat):
                continued_home_meds.append((m_name, stat, reason))
            else:
                withheld_home_meds.append((m_name, stat, reason))

    _add_hm('chk_hm_perin', 'Perindopril', 'sel_hm_perin_dose', 'sel_hm_perin_stat', 'txt_hm_perin_reason', '4 mg OD')
    _add_hm('chk_hm_entresto', 'Entresto (Sacubitril/Valsartan)', 'sel_hm_entresto_dose', 'sel_hm_entresto_stat', 'txt_hm_entresto_reason', '50 mg BD')
    _add_hm('chk_hm_empa', 'Empagliflozin', 'sel_hm_empa_dose', 'sel_hm_empa_stat', 'txt_hm_empa_reason', '10 mg OD')
    _add_hm('chk_hm_dapa', 'Dapagliflozin', 'sel_hm_dapa_dose', 'sel_hm_dapa_stat', 'txt_hm_dapa_reason', '10 mg OD')
    _add_hm('chk_hm_atorva', 'Atorvastatin', 'sel_hm_atorva_dose', 'sel_hm_atorva_stat', 'txt_hm_atorva_reason', '40 mg OD')
    _add_hm('chk_hm_metformin', 'Metformin', 'sel_hm_metformin_dose', 'sel_hm_metformin_stat', 'txt_hm_metformin_reason', '500 mg BD')

    # SC Insulin
    if ss.get('chk_hm_ins'):
        type1 = ss.get('sel_hm_ins_t1', 'SC Actrapid')
        dose1 = ss.get('txt_hm_ins_d1', '')
        freq1 = ss.get('sel_hm_ins_f1', 'TDS')
        type2 = ss.get('sel_hm_ins_t2', 'None')
        dose2 = ss.get('txt_hm_ins_d2', '')
        freq2 = ss.get('sel_hm_ins_f2', 'ON')
        stat = ss.get('sel_hm_ins_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_ins_reason', '')
        m_name = f"SC Insulin: {type1} {dose1} {freq1}".strip()
        if type2 and type2 != 'None' and dose2.strip():
            m_name += f" + {type2} {dose2} {freq2}"
        e_str = f"• {m_name} — [{stat}]" + (f" (Reason: {reason})" if reason else "")
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    _add_hm('chk_hm_glic', 'Gliclazide', 'sel_hm_glic_dose', 'sel_hm_glic_stat', 'txt_hm_glic_reason', '60 mg OD')
    _add_hm('chk_hm_glyprin', 'Glyprin (Aspirin)', 'sel_hm_glyprin_dose', 'sel_hm_glyprin_stat', 'txt_hm_glyprin_reason', '100 mg OD')
    _add_hm('chk_hm_spiro', 'Spironolactone', 'sel_hm_spiro_dose', 'sel_hm_spiro_stat', 'txt_hm_spiro_reason', '25 mg OD')
    _add_hm('chk_hm_fruse', 'Frusemide', 'sel_hm_fruse_dose', 'sel_hm_fruse_stat', 'txt_hm_fruse_reason', '40 mg OD')
    _add_hm('chk_hm_amlo', 'Amlodipine', 'sel_hm_amlo_dose', 'sel_hm_amlo_stat', 'txt_hm_amlo_reason', '10 mg OD')
    _add_hm('chk_hm_felodipine', 'Felodipine', 'sel_hm_felod_dose', 'sel_hm_felod_stat', 'txt_hm_felod_reason', '5 mg OD')
    _add_hm('chk_hm_biso', 'Bisoprolol', 'sel_hm_biso_dose', 'sel_hm_biso_stat', 'txt_hm_biso_reason', '2.5 mg OD')
    _add_hm('chk_hm_metop', 'Metoprolol', 'sel_hm_metop_dose', 'sel_hm_metop_stat', 'txt_hm_metop_reason', '50 mg BD')
    _add_hm('chk_hm_carved', 'Carvedilol', 'sel_hm_carved_dose', 'sel_hm_carved_stat', 'txt_hm_carved_reason', '6.25 mg BD')
    _add_hm('chk_hm_prazo', 'Prazosin', 'sel_hm_prazo_dose', 'sel_hm_prazo_stat', 'txt_hm_prazo_reason', '1 mg TDS')
    _add_hm('chk_hm_o_aug', 'Oral Augmentin', 'sel_hm_o_aug_dose', 'sel_hm_o_aug_stat', 'txt_hm_o_aug_reason', '625 mg TDS')
    _add_hm('chk_hm_o_unasyn', 'Oral Unasyn', 'sel_hm_o_unasyn_dose', 'sel_hm_o_unasyn_stat', 'txt_hm_o_unasyn_reason', '375 mg BD')
    _add_hm('chk_hm_o_clinda', 'Oral Clindamycin', 'sel_hm_o_clinda_dose', 'sel_hm_o_clinda_stat', 'txt_hm_o_clinda_reason', '300 mg TDS')
    _add_hm('chk_hm_o_cloxa', 'Oral Cloxacillin', 'sel_hm_o_cloxa_dose', 'sel_hm_o_cloxa_stat', 'txt_hm_o_cloxa_reason', '500 mg QID')
    _add_hm('chk_hm_o_cipro', 'Oral Ciprofloxacin', 'sel_hm_o_cipro_dose', 'sel_hm_o_cipro_stat', 'txt_hm_o_cipro_reason', '500 mg BD')

    # Inhalers Pre-admission
    _add_hm('chk_hm_salb_mdi', 'MDI Salbutamol 100mcg', 'sel_hm_salb_mdi_dose', 'sel_hm_salb_mdi_stat', 'txt_hm_salb_mdi_reason', '2 puffs PRN')
    _add_hm('chk_hm_berodual', 'MDI Berodual', 'sel_hm_berodual_dose', 'sel_hm_berodual_stat', 'txt_hm_berodual_reason', '2 puffs PRN')
    _add_hm('chk_hm_spiriva', 'Respimat Spiriva 2.5mcg', 'sel_hm_spiriva_dose', 'sel_hm_spiriva_stat', 'txt_hm_spiriva_reason', '2 puffs OD')
    _add_hm('chk_hm_spiolto', 'Spiolto Respimat', 'sel_hm_spiolto_dose', 'sel_hm_spiolto_stat', 'txt_hm_spiolto_reason', '2 puffs OD')

    _add_hm('chk_hm_coralen', 'Coralen (Ivabradine)', 'sel_hm_coralen_dose', 'sel_hm_coralen_stat', 'txt_hm_coralen_reason', '5 mg BD')
    _add_hm('chk_hm_plavix', 'Plavix (Clopidogrel)', 'sel_hm_plavix_dose', 'sel_hm_plavix_stat', 'txt_hm_plavix_reason', '75 mg OD')
    _add_hm('chk_hm_brilinta', 'Brilinta (Ticagrelor)', 'sel_hm_brilinta_dose', 'sel_hm_brilinta_stat', 'txt_hm_brilinta_reason', '90 mg BD')
    _add_hm('chk_hm_digoxin', 'Digoxin', 'sel_hm_digoxin_dose', 'sel_hm_digoxin_stat', 'txt_hm_digoxin_reason', '0.125 mg OD')
    _add_hm('chk_hm_verapamil', 'Verapamil', 'sel_hm_verapamil_dose', 'sel_hm_verapamil_stat', 'txt_hm_verapamil_reason', '40 mg TDS')

    # Custom Home Meds
    if ss.get('chk_hm_custom') and ss.get('txt_hm_custom_name'):
        m_name = str(ss.get('txt_hm_custom_name', '')).strip()
        stat = ss.get('sel_hm_custom_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_custom_reason', '')
        if m_name:
            e_str = f"• {m_name} — [{stat}]" + (f" (Reason: {reason})" if reason else "")
            home_meds_list.append(e_str)
            if _is_continued_home_med(stat):
                continued_home_meds.append((m_name, stat, reason))
            else:
                withheld_home_meds.append((m_name, stat, reason))

    # Steroids
    pred_summary = ''
    if ss.get('chk_p_reg'):
        p_ind = ss.get('txt_p_ind', '')
        p_steps = []
        for i_p in range(1, 7):
            f_val = ss.get(f'sel_p_f{i_p}', 'OFF' if i_p > 3 else 'OD')
            if f_val and f_val != 'OFF':
                d_val = ss.get(f'sel_p_d{i_p}', '30 mg' if i_p==1 else ('20 mg' if i_p==2 else '10 mg'))
                dur_val = ss.get(f'sel_p_dur{i_p}', '5 days')
                prefix = f"Step {i_p}: " if i_p == 1 else f"Step {i_p}: Then "
                p_steps.append(f"  - {prefix}Prednisolone {d_val} {f_val} for {dur_val}")
        if p_steps:
            hdr = f"Oral Prednisolone Regimen (Indication: {p_ind}):" if p_ind else "Oral Prednisolone Regimen:"
            pred_summary = hdr + "\n" + "\n".join(p_steps)

    dexa_summary = ''
    if ss.get('chk_d_reg'):
        d_ind = ss.get('txt_d_ind', '')
        d_steps = []
        for i_d in range(1, 5):
            f_val = ss.get(f'sel_d_f{i_d}', 'OFF' if i_d > 2 else 'OD')
            if f_val and f_val != 'OFF':
                d_val = ss.get(f'sel_d_d{i_d}', '6 mg' if i_d==1 else '4 mg')
                dur_val = ss.get(f'sel_d_dur{i_d}', '5 days')
                prefix = f"Step {i_d}: " if i_d == 1 else f"Step {i_d}: Then "
                d_steps.append(f"  - {prefix}Dexamethasone {d_val} {f_val} for {dur_val}")
        if d_steps:
            hdr = f"Oral Dexamethasone Regimen (Indication: {d_ind}):" if d_ind else "Oral Dexamethasone Regimen:"
            dexa_summary = hdr + "\n" + "\n".join(d_steps)

    ste_custom_summary = ''
    if ss.get('chk_ste_custom'):
        ste_det = ss.get('txt_ste_custom', '').strip()
        if ste_det:
            ste_custom_summary = f"Other Steroid Regime: {ste_det}"

    return {
        'home_meds_list': home_meds_list,
        'continued_home_meds': continued_home_meds,
        'withheld_home_meds': withheld_home_meds,
        'pred_regimen_summary': pred_summary,
        'dexa_regimen_summary': dexa_summary,
        'ste_custom_summary': ste_custom_summary
    }

def _apply_draft_to_session_state(data_dict):
    if not isinstance(data_dict, dict):
        return
    for k, v in data_dict.items():
        if _is_system_or_widget_key(k):
            continue
        # Auto-convert YYYY-MM-DD date strings back to datetime.date objects for date_input widgets
        if isinstance(v, str) and re.match(r'^\d{4}-\d{2}-\d{2}$', v):
            try:
                v = datetime.datetime.strptime(v, '%Y-%m-%d').date()
            except Exception:
                pass
        st.session_state[k] = v
    # Force Streamlit to re-bind st.data_editor with fresh restored values
    st.session_state["draft_restore_version"] = st.session_state.get("draft_restore_version", 0) + 1
    for ed_k in ["mob_editor_labs", "mob_editor_abg", "df_labs_template", "df_abg_template"]:
        if ed_k in st.session_state:
            del st.session_state[ed_k]




def _get_active_inpatient_meds_summary(ss):
    meds = []
    # IV / Injectable & Nebs
    if ss.get('chk_in_unasyn'): meds.append(f"IV Unasyn {ss.get('sel_in_unasyn_d', '1.5g')} {ss.get('sel_in_unasyn_f', 'TDS')}")
    if ss.get('chk_in_aug'): meds.append(f"IV Augmentin {ss.get('sel_in_aug_d', '1.2g')} {ss.get('sel_in_aug_f', 'TDS')}")
    if ss.get('chk_in_cloxa_iv'): meds.append(f"IV Cloxacillin {ss.get('sel_in_cloxa_iv_d', '1g')} {ss.get('sel_in_cloxa_iv_f', 'QID')}")
    if ss.get('chk_in_cefaz_iv'): meds.append(f"IV Cefazolin {ss.get('sel_in_cefaz_iv_d', '1g')} {ss.get('sel_in_cefaz_iv_f', 'TDS')}")
    if ss.get('chk_in_mero'): meds.append(f"IV Meropenem {ss.get('sel_in_mero_d', '1g')} {ss.get('sel_in_mero_f', 'TDS')}")
    if ss.get('chk_in_tazo'): meds.append(f"IV Tazosin {ss.get('sel_in_tazo_d', '4.5g')} {ss.get('sel_in_tazo_f', 'TDS')}")
    if ss.get('chk_in_cefep'): meds.append(f"IV Cefepime {ss.get('sel_in_cefep_d', '1g')} {ss.get('sel_in_cefep_f', 'BD')}")
    if ss.get('chk_in_isoket'): meds.append(f"IV Isoket Infusion {ss.get('sel_in_isoket_rate', '2-20 mg/hr')}")
    if ss.get('chk_in_labetalol'): meds.append(f"IV Labetalol {ss.get('sel_in_labetalol_d', '20mg STAT')}")
    if ss.get('chk_in_ceftri'): meds.append(f"IV Ceftriaxone {ss.get('sel_in_ceftri_d', '1g')} {ss.get('sel_in_ceftri_f', 'OD')}")
    if ss.get('chk_in_fortum'): meds.append(f"IV Fortum {ss.get('sel_in_fortum_d', '1g')} {ss.get('sel_in_fortum_f', 'TDS')}")
    if ss.get('chk_in_hcort'): meds.append(f"IV Hydrocortisone {ss.get('sel_in_hcort_d', '100mg')} {ss.get('sel_in_hcort_f', 'TDS')}")
    if ss.get('chk_in_dexain'): meds.append(f"IV Dexamethasone {ss.get('sel_in_dexain_d', '6mg')} {ss.get('sel_in_dexain_f', 'OD')}")
    if ss.get('chk_in_panto'): meds.append(f"IV Pantoprazole {ss.get('sel_in_panto_d', '40mg')} {ss.get('sel_in_panto_f', 'OD')}")
    
    # Respiratory / Inhalers & IV Salbutamol
    if ss.get('chk_in_salb_iv'): meds.append(f"IVI Salbutamol {ss.get('sel_in_salb_iv_d', '5 mcg/min')}")
    if ss.get('chk_in_salb'): meds.append(f"Neb Salbutamol {ss.get('sel_in_salb_f', 'QID')}")
    if ss.get('chk_in_comb_neb'): meds.append(f"Neb Combivent {ss.get('sel_in_comb_f', 'QID')}")
    if ss.get('chk_in_gtn_neb'): meds.append("Neb GTN 5mg PRN")
    if ss.get('chk_in_pulm'): meds.append(f"Neb Pulmicort {ss.get('sel_in_pulm_d', '0.5mg BD')}")
    if ss.get('chk_in_acyclo'): meds.append(f"IV Acyclovir {ss.get('sel_in_acyclo_d', '500mg')} {ss.get('sel_in_acyclo_f', 'TDS')}")
    if ss.get('chk_in_salb_mdi'): meds.append(f"MDI Salbutamol {ss.get('sel_in_salb_mdi_f', '2 puffs PRN')}")
    if ss.get('chk_in_berodual'): meds.append(f"MDI Berodual {ss.get('sel_in_berodual_f', '2 puffs PRN')}")
    if ss.get('chk_in_spiriva'): meds.append(f"Respimat Spiriva {ss.get('sel_in_spiriva_f', '2 puffs OD')}")
    if ss.get('chk_in_spiolto'): meds.append(f"Spiolto Respimat {ss.get('sel_in_spiolto_f', '2 puffs OD')}")
    
    # Oral Meds
    if ss.get('chk_in_o_isordil'): meds.append(f"Oral Isordil 10mg {ss.get('sel_in_o_isordil_f', 'TDS')}")
    if ss.get('chk_in_o_imdur'): meds.append(f"Oral Imdur {ss.get('sel_in_o_imdur_d', '60mg')} OD")
    if ss.get('chk_in_o_vastarel'): meds.append("Oral Vastarel (Trimetazidine) 20mg TDS")
    if ss.get('chk_in_o_vildag'): meds.append(f"Oral Vildagliptin 50mg {ss.get('sel_in_o_vildag_f', 'BD')}")
    if ss.get('chk_in_o_aug'): meds.append(f"Oral Augmentin {ss.get('sel_in_o_aug_d', '625mg')} {ss.get('sel_in_o_aug_f', 'TDS')}")
    if ss.get('chk_in_o_unasyn'): meds.append(f"Oral Unasyn {ss.get('sel_in_o_unasyn_d', '375mg')} {ss.get('sel_in_o_unasyn_f', 'BD')}")
    if ss.get('chk_in_o_clinda'): meds.append(f"Oral Clindamycin {ss.get('sel_in_o_clinda_d', '300mg')} {ss.get('sel_in_o_clinda_f', 'TDS')}")
    if ss.get('chk_in_o_cloxa'): meds.append(f"Oral Cloxacillin {ss.get('sel_in_o_cloxa_d', '500mg')} {ss.get('sel_in_o_cloxa_f', 'QID')}")
    if ss.get('chk_in_o_cipro'): meds.append(f"Oral Ciprofloxacin {ss.get('sel_in_o_cipro_d', '500mg')} {ss.get('sel_in_o_cipro_f', 'BD')}")
    if ss.get('chk_in_o_felod'): meds.append(f"Oral Felodipine {ss.get('sel_in_o_felod_d', '5mg')} {ss.get('sel_in_o_felod_f', 'OD')}")
    if ss.get('chk_in_o_amlo'): meds.append(f"Oral Amlodipine {ss.get('sel_in_o_amlo_d', '5mg')} {ss.get('sel_in_o_amlo_f', 'OD')}")
    if ss.get('chk_in_o_prazo'): meds.append(f"Oral Prazosin {ss.get('sel_in_o_prazo_d', '1mg')} {ss.get('sel_in_o_prazo_f', 'BD')}")
    if ss.get('chk_in_o_biso'): meds.append(f"Oral Bisoprolol {ss.get('sel_in_o_biso_d', '2.5mg')} {ss.get('sel_in_o_biso_f', 'OD')}")
    if ss.get('chk_in_o_metop'): meds.append(f"Oral Metoprolol {ss.get('sel_in_o_metop_d', '50mg')} {ss.get('sel_in_o_metop_f', 'BD')}")
    if ss.get('chk_in_o_carved'): meds.append(f"Oral Carvedilol {ss.get('sel_in_o_carved_d', '6.25mg')} {ss.get('sel_in_o_carved_f', 'BD')}")
    if ss.get('chk_in_o_spiro'): meds.append(f"Oral Spironolactone {ss.get('sel_in_o_spiro_d', '25mg')} {ss.get('sel_in_o_spiro_f', 'OD')}")
    if ss.get('chk_in_o_fruse'): meds.append(f"Oral Frusemide {ss.get('sel_in_o_fruse_d', '40mg')} {ss.get('sel_in_o_fruse_f', 'OD')}")
    if ss.get('chk_in_o_dapa'): meds.append(f"Oral Dapagliflozin {ss.get('sel_in_o_dapa_d', '10mg')} {ss.get('sel_in_o_dapa_f', 'OD')}")
    if ss.get('chk_in_o_empa'): meds.append(f"Oral Empagliflozin {ss.get('sel_in_o_empa_d', '10mg')} {ss.get('sel_in_o_empa_f', 'OD')}")
    if ss.get('chk_in_o_plavix'): meds.append("Oral Plavix (Clopidogrel) 75mg OD")
    if ss.get('chk_in_o_brilinta'): meds.append(f"Oral Brilinta {ss.get('sel_in_o_bril_d', '90mg BD')}")
    
    custom = ss.get('txt_inmed_custom', '').strip()
    if custom:
        meds.append(f"Others/Infusions: {custom}")
        
    return ", ".join(meds) if meds else "As prescribed on chart"


def _on_click_copy_live(text_key):
    patient_name = st.session_state.get('patient_name', '')
    rn_mrn = st.session_state.get('rn_mrn', '')
    ward_bed = st.session_state.get('ward_bed', '')
    vmo_name = st.session_state.get('txt_vmo_name', '') or st.session_state.get('txt_vmo_name_tab7', '') or 'Dr Carmen Koay Gaik Bee'
    
    dt_val = st.session_state.get('dt_wr_first') or st.session_state.get('dt_wr_first_block')
    review_date_str = dt_val.strftime('%d/%m/%Y') if dt_val else '05/12/2026'

    # 1. Problem List & History
    active_prob_str = _get_active_problem_list_summary(st.session_state) or "Nil active acute problems selected"
    hx_str = st.session_state.get('txt_history', '').strip()
    prob_line = f"{active_prob_str}"
    if hx_str:
        prob_line += f" | Hx: {hx_str}"

    # 2. General Condition, Vitals & Hemodynamics
    live_hr = st.session_state.get('num_hr_bpm', 0)
    live_sbp = st.session_state.get('num_sbp_mmHg', 0)
    live_dbp = st.session_state.get('num_dbp_mmHg', 0)
    live_rr = st.session_state.get('num_rr_min', 0)
    live_spo2 = st.session_state.get('num_spo2_pct', 0)
    live_fio2 = st.session_state.get('num_fio2_pct', 0)
    live_pao2 = st.session_state.get('num_pao2_mmHg', 0.0)
    live_paco2 = st.session_state.get('num_paco2_mmHg', 0.0)
    live_ph = st.session_state.get('num_abg_ph', 0.0)
    live_target_m = st.session_state.get('num_target_map', 0.0)

    live_color = st.session_state.get('sel_pt_color', 'Pink')
    live_resp_list = st.session_state.get('mult_resp_pattern', ['Normal / Unlabored'])
    live_resp_str = ", ".join(live_resp_list) if isinstance(live_resp_list, list) and live_resp_list else "Normal / Unlabored"
    live_p_vol = st.session_state.get('sel_pulse_vol', 'Normal')
    live_p_rhythm = st.session_state.get('sel_pulse_rhythm', 'Regular')

    live_gcs_loc = st.session_state.get('sel_gcs_loc', 'Active / Alert')
    live_gcs_num = st.session_state.get('num_gcs_score', 0)
    gcs_str = f"GCS {live_gcs_num}/15 ({live_gcs_loc})" if live_gcs_num > 0 else f"LOC: {live_gcs_loc}"

    l_map = round(live_dbp + (live_sbp - live_dbp) / 3.0, 1) if (live_sbp > 0 and live_dbp > 0) else 0.0
    l_si = round(live_hr / live_sbp, 2) if (live_hr > 0 and live_sbp > 0) else 0.0
    fio2_calc = live_fio2 if live_fio2 > 0 else 21
    l_pf = round(live_pao2 / (fio2_calc / 100.0), 1) if live_pao2 > 0 else 0.0
    l_sf = round((live_spo2 / fio2_calc) * 100.0, 1) if live_spo2 > 0 else 0.0
    l_rox = round((live_spo2 / fio2_calc) / (live_rr if live_rr > 0 else 1.0), 2) if (live_spo2 > 0 and live_rr > 0) else 0.0
    target_m_val = live_target_m if live_target_m > 0 else 65.0
    m_stat = "Target Met" if l_map >= target_m_val else f"Below Target ({target_m_val})"

    ino_needed = st.session_state.get('sel_inotropes_needed', 'No')
    ino_list = st.session_state.get('mult_inotropes_ward', [])
    active_ino_list = [x for x in ino_list if x != 'Nil / None'] if isinstance(ino_list, list) else []
    ino_rem = st.session_state.get('txt_inotropes_remarks', '').strip()

    g_d = str(st.session_state.get('txt_inotropes_max_dose', '') or '').strip()
    if not g_d: g_d = str(st.session_state.get('txt_plan_ino_final_dose', '') or '').strip()
    if not g_d and st.session_state.get('num_inp_wt_dose'):
        calc_d_val = st.session_state.get('num_inp_wt_dose')
        if float(calc_d_val or 0) > 0: g_d = f"{calc_d_val} mcg/kg/min"

    g_r = str(st.session_state.get('txt_inotropes_max_rate', '') or '').strip()
    if not g_r and st.session_state.get('num_inp_rate_val'):
        calc_r_val = st.session_state.get('num_inp_rate_val')
        if float(calc_r_val or 0) > 0: g_r = f"{calc_r_val} mL/hr"
    
    ino_item_strings = []
    for item_name in active_ino_list:
        k_s = item_name.lower().replace(' ', '_').replace('/', '_')
        d_v = str(st.session_state.get(f"txt_ino_dose_{k_s}", "") or "").strip()
        r_v = str(st.session_state.get(f"txt_ino_rate_{k_s}", "") or "").strip()
        
        if not d_v: d_v = g_d
        if not r_v: r_v = g_r

        item_str = item_name
        sub = []
        if d_v:
            if not any(u in d_v.lower() for u in ['mcg', 'mg', 'u', 'unit']):
                d_v += " u/min" if 'vasopressin' in item_name.lower() else " mcg/kg/min"
            sub.append(f"Dose: {d_v}")
        if r_v:
            if not any(u in r_v.lower() for u in ['ml', 'hr']):
                r_v += " mL/hr"
            sub.append(f"Rate: {r_v}")
        if sub: item_str += f" ({' | '.join(sub)})"
        ino_item_strings.append(item_str)
        
    if not ino_item_strings and ino_needed == 'Yes':
        sub = []
        if g_d: sub.append(f"Dose: {g_d}")
        if g_r: sub.append(f"Rate: {g_r}")
        if sub: ino_item_strings.append(f"Inotropes ({' | '.join(sub)})")
        
    ino_full_summary = " | ".join(ino_item_strings) if ino_item_strings else ""
    inotropes_phrase = " no inotropes" if (ino_needed != 'Yes' or not ino_full_summary) else f" Inotropes: {ino_full_summary}"
    
    dt_o2_w_live = st.session_state.get('dt_o2_weaned')
    str_o2_w_live = dt_o2_w_live.strftime('%d/%m/%Y') if dt_o2_w_live else ''
    txt_o2_w_live = st.session_state.get('txt_o2_weaned_detail', '').strip()
    o2_wean_live_str = f"**Weaned to Low-Flow O2:** {txt_o2_w_live}" + (f" on {str_o2_w_live}" if str_o2_w_live else "") if txt_o2_w_live else f"**Weaned to O2:** {fio2_calc}% / {live_resp_str}"
    
    dt_ino_off_live = st.session_state.get('txt_inotropes_off_dt')
    str_ino_off_live = dt_ino_off_live.strftime('%d/%m/%Y') if dt_ino_off_live else ''
    ino_off_live_str = f"**Inotropes OFF Date:** {str_ino_off_live}" + (f" ({ino_rem})" if ino_rem else "") if str_ino_off_live else "**Inotropes Status:** Off / Weaned"

    live_crt = st.session_state.get('num_crt_sec', 0.0)
    live_lac = st.session_state.get('num_serum_lactate', 0.0)
    live_dxt = st.session_state.get('txt_dxt', '').strip()
    live_ketone = st.session_state.get('txt_ketone', '').strip()
    live_uo = st.session_state.get('txt_uo', '').strip()

    # Build VS & Hemodynamics lines
    hr_line = f"HR {live_hr} bpm ({live_p_vol}, {live_p_rhythm})" if live_hr > 0 else "HR 90 bpm (Normal, Regular)"
    bp_line = f" BP {live_sbp}/{live_dbp} mmHg (MAP {l_map} mmHg [{m_stat}]{inotropes_phrase}\nShock Index {l_si})" if (live_sbp > 0 and live_dbp > 0) else f" BP 120/80 mmHg (MAP 93.3 mmHg [Target Met]{inotropes_phrase}\nShock Index 0.75)"
    rr_line = f"RR {live_rr}/min ({live_resp_str})" if live_rr > 0 else "RR 18/min (Normal / Unlabored)"
    
    spo2_val_str = f" SpO2 {live_spo2}% (FiO2 {fio2_calc}%" if live_spo2 > 0 else " SpO2 98% (FiO2 21%"
    if l_pf > 0:
        spo2_val_str += f", P/F {l_pf}, ROX {l_rox})"
    else:
        spo2_val_str += ", P/F 381.0, ROX 0.26)"
    
    ph_line = f"pH {live_ph}, Periphery: {live_color}" if live_ph > 0 else f"pH 7.4, Periphery: {live_color}"
    
    gcs_crt_line = f"{gcs_str}"
    if live_crt > 0: gcs_crt_line += f", CRT {live_crt}s"
    if live_lac > 0: gcs_crt_line += f", Lactate {live_lac} mmol/L"
    
    mon_items = []
    if live_dxt: mon_items.append(f"DXT: {live_dxt}")
    if live_ketone: mon_items.append(f"Ketone: {live_ketone}")
    if live_uo: mon_items.append(f"U/O: {live_uo}")
    if mon_items:
        gcs_crt_line += f" | \n{', '.join(mon_items)}"

    # 3. POCUS & VExUS
    pocus_heart_status = st.session_state.get('sel_pocus_heart_status', 'Not Done')
    live_pocus_h = st.session_state.get('txt_pocus_heart', '').strip()
    if pocus_heart_status == 'Done':
        cardiac_str = f"Cardiac: {live_pocus_h}" if live_pocus_h else "Cardiac: Examined"
    else:
        cardiac_str = "Cardiac: Not Examined"

    pocus_lung_status = st.session_state.get('sel_pocus_lung_status', 'Not Done')
    rad_lung_mode = st.session_state.get('rad_lung_mode', '12-Zone Assessment (Score /36)')
    live_pocus_l = st.session_state.get('txt_pocus_lung', '').strip()
    live_lus_score = st.session_state.get('num_lus_score', 0)
    if pocus_lung_status == 'Done':
        lung_str = f"LUS ({rad_lung_mode}): {live_lus_score}" + (f" ({live_pocus_l})" if live_pocus_l else "")
    else:
        lung_str = "Lung: Not Examined"

    pocus_vessels_status = st.session_state.get('sel_pocus_vessels_status', 'Not Done')
    live_ivc_d = st.session_state.get('num_ivc_diam', 0.0)
    live_ivc_c = st.session_state.get('sel_ivc_coll', 'Not Examined')
    live_vexus = st.session_state.get('sel_vexus_grade', 'Not Done')
    if pocus_vessels_status == 'Done':
        vessels_str = f"IVC: {live_ivc_d}cm ({live_ivc_c}) [{live_vexus}]"
    else:
        vessels_str = "Vessels: Not Examined"

    # DVT POCUS
    dvt_status = st.session_state.get('sel_dvt_status', 'Not Done')
    live_dvt_rem = st.session_state.get('txt_dvt_remarks', '').strip()
    if dvt_status == 'Done':
        pop_l = st.session_state.get('sel_pop_l', 'Compressible [No DVT]')
        pop_r = st.session_state.get('sel_pop_r', 'Compressible [No DVT]')
        fem_l = st.session_state.get('sel_fem_l', 'Compressible [No DVT]')
        fem_r = st.session_state.get('sel_fem_r', 'Compressible [No DVT]')

        is_all_comp = all("Compressible" in v for v in [pop_l, pop_r, fem_l, fem_r]) and not any("Non-compressible" in v for v in [pop_l, pop_r, fem_l, fem_r])
        if is_all_comp and not live_dvt_rem:
            dvt_pocus_str = "DVT POCUS: All 4 veins compressible [No DVT]"
        else:
            dvt_pocus_str = f"DVT POCUS: Pop L {pop_l}, R {pop_r} | Fem L {fem_l}, R {fem_r}"
            if live_dvt_rem:
                dvt_pocus_str += f" ({live_dvt_rem})"
    else:
        dvt_pocus_str = "DVT POCUS: Not Done"

    # VTI / PLR
    vti_status = st.session_state.get('sel_vti_status', 'Not Done')
    vti_str = ""
    if vti_status == 'Done':
        vti_pre_val = st.session_state.get('num_vti_pre', 0.0)
        vti_post_val = st.session_state.get('num_vti_post', 0.0)
        vti_delta = round(((vti_post_val - vti_pre_val) / vti_pre_val) * 100.0, 1) if vti_pre_val > 0 else 0.0
        live_plr_com = st.session_state.get('txt_plr_comment', '').strip()
        vti_str = f" | ΔVTI: {vti_delta}%" + (f" ({live_plr_com})" if live_plr_com else "")

    # USG Interpretation
    interp_fluid_hemo = st.session_state.get('txt_interp_fluid_hemo_status', '').strip()
    interp_usg_dx = st.session_state.get('txt_interp_usg_dx', '').strip()
    interp_cardiac = st.session_state.get('txt_interp_cardiac_fn', '').strip()
    interp_lung = st.session_state.get('txt_interp_lung', '').strip()
    interp_overall = st.session_state.get('txt_overall_interpretation', '').strip()

    interp_parts = []
    if interp_fluid_hemo: interp_parts.append(f"Fluid/Hemo Status: {interp_fluid_hemo}")
    if interp_usg_dx: interp_parts.append(f"USG Dx: {interp_usg_dx}")
    if interp_cardiac: interp_parts.append(f"Cardiac Fn: {interp_cardiac}")
    if interp_lung: interp_parts.append(f"Lung Interp: {interp_lung}")
    if interp_overall: interp_parts.append(f"Master Impression: {interp_overall}")

    pocus_interp_str = " | ".join(interp_parts) if interp_parts else "See POCUS notes"

    pocus_line_items = [x for x in [cardiac_str, lung_str, vessels_str] if "Not Examined" not in x]
    pocus_line_str = " | ".join(pocus_line_items) if pocus_line_items else "Cardiac: EF normal | LUS: 0 (A-lines) | IVC: 1.8cm [VExUS: Not Done]"
    if vti_str: pocus_line_str += vti_str

    # Resus Directive
    live_resus_rec = st.session_state.get('sel_resus_recommendation', 'Full Code')
    resus_plan_notes = st.session_state.get('txt_resus_discussion', '').strip() or st.session_state.get('txt_sec12_others', '').strip() or 'Full active ward resuscitation & management'

    # Planned Repeat Investigations & Imaging (Structured)
    dt_plan_ix = st.session_state.get('dt_plan_ix_date')
    dt_ix_str = dt_plan_ix.strftime('%d/%m/%Y') if dt_plan_ix else ''
    mult_ix = st.session_state.get('mult_plan_ix', [])
    ix_mult_str = ", ".join(mult_ix) if isinstance(mult_ix, list) and mult_ix else ""
    special_ix = st.session_state.get('txt_plan_ix_special', '').strip()

    dt_plan_img = st.session_state.get('dt_plan_img_date')
    dt_img_str = dt_plan_img.strftime('%d/%m/%Y') if dt_plan_img else ''
    mult_img = st.session_state.get('mult_plan_img', [])
    img_mult_str = ", ".join(mult_img) if isinstance(mult_img, list) and mult_img else ""

    ix_rpt_block = "Investigations to rpt\n"
    if ix_mult_str:
        ix_rpt_block += f"Selected Labs: {ix_mult_str}" + (f" (Target Date: {dt_ix_str})" if dt_ix_str else "") + "\n"
    if special_ix:
        ix_rpt_block += f"Special Ix: {special_ix}\n"

    img_rpt_block = "Imaging\n"
    if img_mult_str:
        img_rpt_block += f"Selected Imaging: {img_mult_str}" + (f" (Target Date: {dt_img_str})" if dt_img_str else "") + "\n"

    # Meds summary
    meds_summary_str = _get_active_inpatient_meds_summary(st.session_state) or "As prescribed on chart"

    # Fluid plan
    iv_given = st.session_state.get('sel_iv_fluid_given', 'No')
    live_drip_type = st.session_state.get('sel_fluid_type', 'Nil / None')
    live_ivd_reg = st.session_state.get('txt_ivd_regime', '').strip()
    fluid_targets = st.session_state.get('mult_fluid_target', ['Aim Neutral'])
    fluid_target_str = ", ".join(fluid_targets) if isinstance(fluid_targets, list) and fluid_targets else "Aim Neutral"
    fluid_plan_str = f"Aim balance {fluid_target_str}"
    if iv_given == 'Yes' and live_drip_type != 'Nil / None':
        fluid_plan_str = f"IVD {live_drip_type} ({live_ivd_reg if live_ivd_reg else 'Maintenance'}) | {fluid_plan_str}"

    # Ward Round Management Plan Structure
    # Acute Management Plan
    plan_resp = st.session_state.get('txt_plan_resp', '').strip() or 'Prop up patient, Chest physiotherapy'
    plan_ino_action = st.session_state.get('sel_plan_ino_action', 'Keep Same')
    plan_ino_type = st.session_state.get('txt_plan_ino_type', '').strip()
    plan_ino_init_dose = st.session_state.get('txt_plan_ino_init_dose', '').strip()
    plan_ino_pre_vitals = st.session_state.get('txt_plan_ino_pre_vitals', '').strip()
    plan_ino_final_dose = st.session_state.get('txt_plan_ino_final_dose', '').strip()
    plan_ino_post_vitals = st.session_state.get('txt_plan_ino_post_vitals', '').strip()
    plan_ino_notes = st.session_state.get('txt_plan_ino_notes', '').strip()
    
    ino_summary_parts = []
    if plan_ino_type: ino_summary_parts.append(f"Type: {plan_ino_type}")
    if plan_ino_init_dose: ino_summary_parts.append(f"Initial Dose: {plan_ino_init_dose}")
    if plan_ino_pre_vitals: ino_summary_parts.append(f"Pre-adj Vitals: {plan_ino_pre_vitals}")
    if plan_ino_final_dose: ino_summary_parts.append(f"Final Dose after adjust: {plan_ino_final_dose}")
    if plan_ino_post_vitals: ino_summary_parts.append(f"Post-adj Vitals: {plan_ino_post_vitals}")
    if plan_ino_notes: ino_summary_parts.append(f"Plan: {plan_ino_notes}")
    
    plan_cvs = st.session_state.get('txt_plan_cvs', '').strip()
    if not plan_cvs:
        if ino_summary_parts:
            plan_cvs = f"Action: {plan_ino_action} | Inotropes: " + " | ".join(ino_summary_parts)
        elif ino_needed == 'Yes' and ino_full_summary:
            plan_cvs = f"Action: {plan_ino_action} | Inotropes: {ino_full_summary}"
        else:
            plan_cvs = f"Action: {plan_ino_action} | Inotropes: Off / Wean / Keep" 
    plan_arrhythmia = st.session_state.get('txt_plan_arrhythmia', '').strip()
    plan_fluid = st.session_state.get('txt_plan_fluid', '').strip() or fluid_plan_str
    plan_dm = st.session_state.get('txt_plan_dm', '').strip()
    plan_family = st.session_state.get('txt_plan_family', '').strip()
    sel_abx_dur = st.session_state.get('sel_abx_dur', 'Till review')
    txt_abx_type = st.session_state.get('txt_abx_type', '').strip()
    txt_abx_indication = st.session_state.get('txt_abx_indication', '').strip()
    txt_abx_escalation_order = st.session_state.get('txt_abx_escalation_order', '').strip()

    plan_abx = st.session_state.get('txt_plan_abx', '').strip()
    if not plan_abx:
        abx_parts = []
        if txt_abx_type: abx_parts.append(f"Type: {txt_abx_type}")
        if txt_abx_indication: abx_parts.append(f"Indication: {txt_abx_indication}")
        if sel_abx_dur: abx_parts.append(f"Duration: {sel_abx_dur}")
        if txt_abx_escalation_order: abx_parts.append(f"Escalation Order: {txt_abx_escalation_order}")
        if abx_parts:
            plan_abx = " | ".join(abx_parts)
        else:
            plan_abx = 'Cont ABX per duration'
    plan_meds = st.session_state.get('txt_plan_meds', '').strip()
    plan_update = st.session_state.get('txt_plan_update', '').strip()
    plan_passover = st.session_state.get('txt_plan_passover', '').strip()
    plan_standard = st.session_state.get('txt_plan_standard', '').strip() or 'LMWH 5000u BD, Chest physio, Deep breathing exercise, Limb physio, Rest in bed'
    plan_stat = st.session_state.get('txt_plan_stat', '').strip()
    plan_pm_scan = st.session_state.get('txt_plan_pm_scan', '').strip()

    # Discharge Plan
    plan_dis_date = st.session_state.get('txt_plan_dis_date', '').strip()
    mult_fup_plan = st.session_state.get('mult_fup_plan', [])
    fup_str = ", ".join(mult_fup_plan) if isinstance(mult_fup_plan, list) and mult_fup_plan else "AIM Rapid Review Clinic follow-up in 2 weeks"
    txt_tertiary_clinic = st.session_state.get('txt_plan_tertiary_clinic', '').strip()
    if "Refer Tertiary Specialist Clinic" in fup_str and txt_tertiary_clinic:
        fup_str = fup_str.replace("Refer Tertiary Specialist Clinic", f"Refer Tertiary Specialist Clinic ({txt_tertiary_clinic})")
    plan_dis_fup = st.session_state.get('txt_plan_dis_fup', '').strip() or fup_str

    plan_acute_block = f"""A. Acute Management Plan
1) Respiratory & Oxygenation: {plan_resp}
2) Circulatory: {plan_cvs}"""
    if plan_arrhythmia:
        plan_acute_block += f"\n3) Cardiac Arrhythmia: {plan_arrhythmia}"
    plan_acute_block += f"""\n4) Fluid Management: {plan_fluid} | IV & Oral Meds: {meds_summary_str}"""
    if plan_dm:
        plan_acute_block += f"\n5) Glycemic Management: {plan_dm}"
    if plan_family:
        plan_acute_block += f"\n6) Family Communication & Direction of Care: {plan_family}"
    plan_acute_block += f"\n7) Antibiotics: {plan_abx}"
    if plan_meds:
        plan_acute_block += f"\n8) Medications Adjustments: {plan_meds}"
    if plan_update:
        plan_acute_block += f"\n9) Update Specialist/Consultant: {plan_update}"
    if plan_passover:
        plan_acute_block += f"\n10) Passover On-Call Tasks: {plan_passover}"
    plan_acute_block += f"\n11) Standard Supportive Care: {plan_standard}"
    if plan_stat:
        plan_acute_block += f"\n12) STAT Meds/Procedures: {plan_stat}"
    if plan_pm_scan:
        plan_acute_block += f"\n13) Afternoon Scans/Procedures: {plan_pm_scan}"

    plan_dis_block = f"""\n\nB. Long Term / Discharge Plan
1) Target Discharge Date: {plan_dis_date if plan_dis_date else 'KIV upon clinical stability'}
2) Continued Follow-Up: {plan_dis_fup}
3) Prepare Discharge Summary
4) Pharmacist Counselling"""

    st.session_state[text_key] = f"""ACUTE INTERNAL MEDICINE — DAILY WARD ROUND PROGRESS NOTE

Patient: {patient_name} | RN/MRN: {rn_mrn} | Ward/Bed: {ward_bed}
Physician: {vmo_name} | Review Date: {review_date_str}
--------------------------------------------------------------------------------
📌 WARD FIRST REVIEW [{review_date_str}]
• 1. Problem List & History: 
{prob_line}

• 2. VS & Hemodynamics: 
{hr_line}
{bp_line}
{rr_line}
{spo2_val_str}
{ph_line}
{gcs_crt_line}

POCUS & VExUS: {pocus_line_str}
 Interp: {pocus_interp_str}

• 9. Resus Code & Plan: Directive: {live_resus_rec} | Plan: {resus_plan_notes}


{ix_rpt_block}

{img_rpt_block}

Ward Round Management Plan

{plan_acute_block}
{plan_dis_block}
"""


def _get_p_u(item):
    if isinstance(item, (tuple, list)):
        p = item[0]
        u = item[1] if len(item) > 1 else ""
        return p, u
    return str(item), ""


def _get_export_context(ss):
    # TCA / Follow-up variables (Calculated early for format templates)
    tca_kk_dt = ss.get('dt_tca_kk')
    tca_kk_txt = ss.get('txt_tca_kk', '').strip()
    tca_kk_str = tca_kk_dt.strftime('%d/%m/%Y') if tca_kk_dt else (tca_kk_txt if tca_kk_txt else 'Nil / Not Set')
    
    tca_subspec_dt = ss.get('dt_tca_subspec')
    tca_subspec_str = tca_subspec_dt.strftime('%d/%m/%Y') if tca_subspec_dt else 'Nil / Not Set'
    tca_subspec_name = ss.get('txt_tca_subspec_name', '').strip()

    tca_img_dt = ss.get('dt_tca_imaging')
    tca_img_str = tca_img_dt.strftime('%d/%m/%Y') if tca_img_dt else 'Nil / Not Set'
    tca_img_type = ss.get('txt_tca_imaging_type', '').strip()

    tca_intervention_dt = ss.get('dt_tca_intervention')
    tca_intervention_str = tca_intervention_dt.strftime('%d/%m/%Y') if tca_intervention_dt else 'Nil / Not Set'
    tca_intervention_type = ss.get('txt_tca_intervention_type', '').strip()

    tca_special_ix_dt = ss.get('dt_tca_special_ix')
    tca_special_ix_str = tca_special_ix_dt.strftime('%d/%m/%Y') if tca_special_ix_dt else 'Nil / Not Set'
    tca_special_ix_type = ss.get('txt_tca_special_ix_type', '').strip()

    # Management plan & repeated ix variables
    rpt_labs = ss.get('txt_rpt_labs', '').strip()
    dt_rpt_labs = ss.get('dt_rpt_labs')
    dt_labs_str = dt_rpt_labs.strftime('%d/%m/%Y') if dt_rpt_labs else ''

    rpt_img = ss.get('txt_rpt_imaging', '').strip()
    dt_rpt_img = ss.get('dt_rpt_imaging')
    dt_img_str = dt_rpt_img.strftime('%d/%m/%Y') if dt_rpt_img else ''

    p_resp = ss.get('txt_plan_resp', '').strip()
    p_cvs = ss.get('txt_plan_cvs', '').strip()
    p_feed = ss.get('txt_plan_feeding', '').strip()
    p_fluid = ss.get('txt_plan_fluid', '').strip()
    p_abx = ss.get('txt_plan_abx', '').strip()
    p_tca = ss.get('txt_plan_tca', '').strip()
    p_hd = ss.get('txt_plan_hd', '').strip()
    
    dt_plan_dis = ss.get('dt_plan_dis_date')
    plan_dis_date = dt_plan_dis.strftime('%d/%m/%Y') if dt_plan_dis else ''
    plan_dis_fup = ss.get('txt_plan_dis_fup', '').strip()

    # Demographics & Metadata
    patient_name = ss.get('patient_name', '')
    rn_mrn = ss.get('rn_mrn', '')
    ic_passport = ss.get('ic_passport', '')
    age_sex = ss.get('age_sex', '')
    
    adm_dt = ss.get('adm_date')
    adm_date = adm_dt.strftime('%d/%m/%Y') if adm_dt else ''
    
    dis_dt = ss.get('dis_date')
    dis_date = dis_dt.strftime('%d/%m/%Y') if dis_dt else ''
    
    referral_place = ss.get('referral_place', '')
    referral_other = ss.get('referral_other', '')
    ward_bed = ss.get('ward_bed', '')
    vmo_name = ss.get('txt_vmo_name', '') or ss.get('txt_vmo_name_tab7', '')
    attending_dr = ss.get('attending_dr', '')
    subspec_team = ss.get('subspec_team', '')
    contact_num = ss.get('contact_num', '')
    caretaker = ss.get('caretaker', '')
    address = ss.get('address', '')
    
    # Primary Problems & Diagnoses
    p_ccf = ss.get('chk_p_ccf', False)
    p_apo = ss.get('chk_p_apo', False)
    p_copd = ss.get('chk_p_copd', False)
    p_bronch = ss.get('chk_p_bronch', False)
    bronch_type = ss.get('sel_bronch_type', '')
    bronch_detail = ss.get('txt_bronch_detail', '')
    p_ild = ss.get('chk_p_ild', False)
    ild_type = ss.get('sel_ild_type', '')
    ild_detail = ss.get('txt_ild_detail', '')
    p_sepsis = ss.get('chk_p_sepsis', False)
    sepsis_source = ss.get('txt_sepsis_source', '')
    p_poisoning = ss.get('chk_p_poisoning', False)
    poisoning_detail = ss.get('txt_poisoning_detail', '')
    p_pneu = ss.get('chk_p_pneu', False)
    pneu_type = ss.get('sel_pneu_type', '')
    pneu_detail = ss.get('txt_pneu_detail', '')
    p_snake = ss.get('chk_p_snake', False)
    snake_detail = ss.get('txt_snake_detail', '')
    p_acs = ss.get('chk_p_acs', False)
    acs_type = ss.get('sel_acs_type', '')
    acs_timi = ss.get('txt_acs_timi', '')
    s_acs = ss.get('chk_s_acs', False)
    p_pe = ss.get('chk_p_pe', False)
    pe_category = ss.get('sel_pe_cat_2026', '')
    pe_resp_mod = ss.get('sel_pe_resp_mod_2026', '')
    p_stroke_pri = ss.get('chk_p_stroke_pri', False)
    stroke_type = ss.get('sel_stroke_type_pri', '')
    stroke_subtype = ss.get('sel_stroke_ischemic_sub', '') or ss.get('txt_stroke_hem_detail', '')
    nihss_score = ss.get('txt_nihss_score', '')
    p_withdrawal = ss.get('chk_p_withdrawal', False)
    withdrawal_type = ss.get('sel_withdrawal_type', '')
    p_seizure = ss.get('chk_p_seizure', False)
    seizure_type = ss.get('sel_seizure_type', '')
    seizure_detail = ss.get('txt_seizure_detail', '')
    other_primary = ss.get('txt_other_primary', '')
    
    # Secondary Problems
    s_aki = ss.get('chk_s_aki', False)
    aki_cause = ss.get('txt_aki_cause', '')
    s_ards = ss.get('chk_s_ards', False)
    ards_severity = ss.get('sel_ards_sev', '')
    s_rv_dys = ss.get('chk_s_rv_dys', False)
    s_arrhythmia = ss.get('chk_s_arrhythmia', False)
    arrhythmia_detail = ss.get('txt_arrhythmia_detail', '')
    s_stroke = ss.get('chk_s_stroke', False)
    s_stroke_detail = ss.get('txt_s_stroke_detail', '')
    s_pe_sec = ss.get('chk_s_pe_sec', False)
    s_pe_detail = ss.get('txt_s_pe_detail', '')
    other_secondary = ss.get('txt_other_secondary', '')
    
    # Comorbidities
    c_hf = ss.get('chk_c_hf', False)
    hf_stage = ss.get('sel_hf_stage', '')
    hf_subtype = ss.get('sel_hf_subtype', '')
    hf_detail = ss.get('txt_hf_detail_pre', '') or ss.get('txt_hf_detail_symp', '') or ss.get('txt_hf_detail_adv', '') or ss.get('txt_hf_detail_atrisk', '')
    c_ckd_early = ss.get('chk_c_ckd_early', False)
    ckd_baseline = ss.get('txt_ckd_baseline', '')
    ckd_stage_early = ss.get('sel_ckd_stage_early', '')
    ckd_stage_sel = ckd_stage_early
    c_esrf = ss.get('chk_c_esrf', False)
    esrf_cat = ss.get('sel_esrf_cat', '')
    esrf_detail = ss.get('txt_esrf_detail', '')
    c_cad = ss.get('chk_c_cad', False)
    cad_detail = ss.get('txt_cad_detail', '')
    c_dm = ss.get('chk_c_dm', False)
    dm_detail = ss.get('txt_dm_detail', '')
    c_htn = ss.get('chk_c_htn', False)
    other_comorb = ss.get('txt_other_comorb', '')
    
    mult_frailty = ss.get('mult_frailty', [])
    frailty_selected = ', '.join(mult_frailty) if isinstance(mult_frailty, list) else str(mult_frailty)
    nyha_mets = ss.get('sel_nyha_mets', '')
    func_notes = ss.get('txt_func_notes', '')

    func_parts = []
    if frailty_selected:
        func_parts.append(f"Mobility / Frailty: {frailty_selected}")
    if nyha_mets and nyha_mets != "Not Specified":
        func_parts.append(f"NYHA / Exercise Capacity: {nyha_mets}")
    if func_notes:
        func_parts.append(f"Remarks: {func_notes}")
    func_summary_str = " | ".join(func_parts) if func_parts else "NIL recorded"
    
    # Presentation & Oxygenation
    presentation = ss.get('txt_presentation', '')
    max_o2_modality = ss.get('sel_max_o2', 'Room Air')
    max_fio2 = ss.get('txt_max_fio2', '21')
    o2_duration = ss.get('txt_o2_duration', '')
    o2_conc_dis = ss.get('sel_o2_conc', 'No')
    o2_conc_duration = ss.get('txt_o2_conc_dur', '')
    
    dt_o2_w = ss.get('dt_o2_weaned')
    str_o2_w_date = dt_o2_w.strftime('%d/%m/%Y') if dt_o2_w else ''
    txt_o2_w_det = ss.get('txt_o2_weaned_detail', '').strip()
    
    o2_wean_parts = []
    if txt_o2_w_det: o2_wean_parts.append(txt_o2_w_det)
    if str_o2_w_date: o2_wean_parts.append(f"on {str_o2_w_date}")
    o2_wean_milestone_str = " | ".join(o2_wean_parts) if o2_wean_parts else f"Weaned to {max_o2_modality}"
    
    inotropes_ward = ss.get('mult_inotropes_ward', [])
    inotropes_remarks = ss.get('txt_inotropes_remarks', '')
    dt_ino_off = ss.get('txt_inotropes_off_dt')
    str_ino_off_date = dt_ino_off.strftime('%d/%m/%Y') if dt_ino_off else ''
    ino_off_parts = []
    if str_ino_off_date: ino_off_parts.append(f"Inotropes OFF on {str_ino_off_date}")
    if inotropes_remarks: ino_off_parts.append(f"({inotropes_remarks})")
    inotropes_off_milestone_str = " ".join(ino_off_parts) if ino_off_parts else "Inotropes OFF: Weaned / Off in ward"
    active_ino_export = [x for x in inotropes_ward if x and x != 'Nil / None'] if isinstance(inotropes_ward, list) else []
    
    g_d = str(ss.get('txt_inotropes_max_dose', '') or '').strip()
    if not g_d: g_d = str(ss.get('txt_plan_ino_final_dose', '') or '').strip()
    if not g_d and ss.get('num_inp_wt_dose'):
        calc_d_val = ss.get('num_inp_wt_dose')
        if float(calc_d_val or 0) > 0: g_d = f"{calc_d_val} mcg/kg/min"

    g_r = str(ss.get('txt_inotropes_max_rate', '') or '').strip()
    if not g_r and ss.get('num_inp_rate_val'):
        calc_r_val = ss.get('num_inp_rate_val')
        if float(calc_r_val or 0) > 0: g_r = f"{calc_r_val} mL/hr"

    ino_exp_parts = []
    for item_name in active_ino_export:
        k_s = item_name.lower().replace(' ', '_').replace('/', '_')
        d_v = str(ss.get(f"txt_ino_dose_{k_s}", "") or "").strip()
        r_v = str(ss.get(f"txt_ino_rate_{k_s}", "") or "").strip()
        
        if not d_v: d_v = g_d
        if not r_v: r_v = g_r

        item_str = item_name
        sub = []
        if d_v:
            if not any(u in d_v.lower() for u in ['mcg', 'mg', 'u', 'unit']):
                d_v += " u/min" if 'vasopressin' in item_name.lower() else " mcg/kg/min"
            sub.append(f"Dose: {d_v}")
        if r_v:
            if not any(u in r_v.lower() for u in ['ml', 'hr']):
                r_v += " mL/hr"
            sub.append(f"Rate: {r_v}")
        if sub: item_str += f" ({' | '.join(sub)})"
        ino_exp_parts.append(item_str)
        
    if not ino_exp_parts and (g_d or g_r):
        sub = []
        if g_d: sub.append(f"Dose: {g_d}")
        if g_r: sub.append(f"Rate: {g_r}")
        if sub: ino_exp_parts.append(f"Inotropes ({', '.join(sub)})")
        
    inotropes_str = " | ".join(ino_exp_parts) if ino_exp_parts else 'Nil in ward'
    if inotropes_remarks and inotropes_str != 'Nil in ward':
        inotropes_str += f' [{inotropes_remarks}]'
        
    mult_diet_plan = ss.get('mult_diet_plan', ['Low Salt Diet'])
    txt_so_fluid_balance_aim = ss.get('txt_so_fluid_balance_aim', '')
    chk_so_salt = 'Low Salt Diet' in mult_diet_plan or ss.get('chk_so_salt', False)
    chk_so_dm_diet = 'Diabetic (DM) Diet' in mult_diet_plan or ss.get('chk_so_dm_diet', False)
    chk_so_cbg = ss.get('chk_so_cbg', True)
    txt_so_dxt_target = ss.get('txt_so_dxt_target', '4 - 10 mmol/L')
    chk_so_vte = ss.get('chk_so_vte', True)
    so_vte_detail = ss.get('sel_so_vte_detail', '')
    chk_so_cardiac_mon = ss.get('chk_so_cardiac_mon', False)
    chk_so_io = ss.get('chk_so_io', True)
    chk_so_weight = ss.get('chk_so_weight', False)
    chk_so_fluid_res = ss.get('chk_so_fluid_res', False)
    so_fluid_res_amount = ss.get('sel_fluid_res_amount', '')
    so_notes = ss.get('txt_so_notes', '')
    
    inmed_summary = _get_active_inpatient_meds_summary(ss)
    inmed_list = [m for m in inmed_summary.split(', ') if m and m != 'As prescribed on chart']
    inmed_custom = ss.get('txt_inmed_custom', '')
    
    dialysis_needed = ss.get('sel_dialysis_needed', 'No')
    dialysis_mode = ss.get('sel_dialysis_mode', '')
    dial_dt = ss.get('dt_dialysis')
    dialysis_date = dial_dt.strftime('%d/%m/%Y') if dial_dt else ''
    renal_recovery = ss.get('sel_renal_recovery', '')
    
    proc_pleural = ss.get('chk_proc_pleural', False)
    proc_ascitic = ss.get('chk_proc_ascitic', False)
    proc_lp = ss.get('chk_proc_lumbar', False)
    proc_cvl = ss.get('chk_proc_cvl', False)
    proc_hd_cath = ss.get('chk_proc_bmat', False)
    proc_others_chk = False
    
    cxr_findings = ss.get('txt_cxr', '')
    ecg_findings = ss.get('txt_ecg', '')
    other_ix = ss.get('txt_other_rad', '')
    
    resus_code_selected = ss.get('sel_resus_recommendation', 'Full Code')
    resus_notes = ss.get('txt_resus_discussion', '')
    Advance_directive = ss.get('sel_adv_directive', 'Not Discussed')
    ceiling_str = resus_code_selected if isinstance(resus_code_selected, str) else ', '.join(resus_code_selected)
    
    med_dict = _get_reconciled_meds_data(ss)
    home_meds_list = med_dict['home_meds_list']
    continued_home_meds = med_dict['continued_home_meds']
    withheld_home_meds = med_dict['withheld_home_meds']
    pred_regimen_summary = med_dict['pred_regimen_summary'] or ss.get('txt_pred_summary', '')
    dexa_regimen_summary = med_dict['dexa_regimen_summary'] or ss.get('txt_dexa_summary', '')
    ste_custom_summary = med_dict.get('ste_custom_summary', '')
    
    chk_p_reg = bool(pred_regimen_summary)
    chk_d_reg = bool(dexa_regimen_summary)
    chk_ste_custom = bool(ste_custom_summary)
    ste_custom = ste_custom_summary
    
    adm_dt_val = ss.get('lbl_adm_date')
    date_adm_str = adm_dt_val.strftime('%d/%m/%Y') if adm_dt_val else 'Admission'
    mid1_dt_val = ss.get('lbl_mid1_date')
    date_mid1_str = mid1_dt_val.strftime('%d/%m/%Y') if mid1_dt_val else 'Ward Day 1'
    mid2_dt_val = ss.get('lbl_mid2_date')
    date_mid2_str = mid2_dt_val.strftime('%d/%m/%Y') if mid2_dt_val else 'Ward Day 2'
    mid3_dt_val = ss.get('lbl_mid3_date')
    date_mid3_str = mid3_dt_val.strftime('%d/%m/%Y') if mid3_dt_val else 'Ward Day 3'
    dis_dt_val = ss.get('lbl_dis_date')
    date_dis_str = dis_dt_val.strftime('%d/%m/%Y') if dis_dt_val else 'Predischarge'
    
    dp_lines = []
    txt_first = ss.get('txt_wr_first', '').strip()
    dt_first = ss.get('dt_wr_first_block') or ss.get('dt_wr_first')
    str_first = dt_first.strftime('%d/%m/%Y') if dt_first else ''
    if txt_first: dp_lines.append(f'• Ward First Review ({str_first if str_first else "Admission"}): {txt_first}')
    
    txt_predis = ss.get('txt_wr_predis', '').strip()
    dt_predis = ss.get('dt_wr_predis')
    str_predis = dt_predis.strftime('%d/%m/%Y') if dt_predis else ''
    if txt_predis: dp_lines.append(f'• Predischarge Review ({str_predis if str_predis else "Discharge Day"}): {txt_predis}')

    live_sbp = float(ss.get('num_sbp_mmHg', 120) or 120)
    live_dbp = float(ss.get('num_dbp_mmHg', 80) or 80)
    live_hr = float(ss.get('num_hr_bpm', 90) or 90)
    live_rr = float(ss.get('num_rr_min', 18) or 18)
    live_spo2 = float(ss.get('num_spo2_pct', 98) or 98)
    live_fio2 = float(ss.get('num_fio2_pct', 21) or 21)
    live_pao2 = float(ss.get('num_pao2', 0) or 0)
    calc_map = round(live_dbp + (live_sbp - live_dbp) / 3.0, 1)
    calc_shock_index = round(live_hr / live_sbp, 2) if live_sbp > 0 else 0.75
    fio2_calc = live_fio2 if live_fio2 > 0 else 21
    calc_pf_ratio = round(live_pao2 / (fio2_calc / 100.0), 1) if live_pao2 > 0 else 381.0
    calc_rox_index = round((live_spo2 / fio2_calc) / (live_rr if live_rr > 0 else 1.0), 2) if (live_spo2 > 0 and live_rr > 0) else 0.26

    int_o2 = ss.get('txt_int_o2', '')
    int_o2_remarks = ss.get('txt_int_o2_remarks', '')
    int_fluid = ss.get('txt_int_fluid', '')
    int_fluid_remarks = ss.get('txt_int_fluid_remarks', '')
    int_inotropes = ss.get('txt_int_inotropes', '')
    int_inotropes_acute_remarks = ss.get('txt_int_inotropes_acute_remarks', '')
    ino_acute_str = int_inotropes if int_inotropes else "NIL"
    if int_inotropes_acute_remarks: ino_acute_str += f" ({int_inotropes_acute_remarks})"
    ino_ward_str = inotropes_str if inotropes_str else "Nil"

    # Discharge Meds Selectables
    m_panto = ss.get('chk_m_panto', False); val_panto = ss.get('sel_m_panto_dose', '40mg OD')
    m_caco3 = ss.get('chk_m_caco3', False); val_caco3 = ss.get('sel_m_caco3_dose', '500 mg BD')
    m_rocal = ss.get('chk_m_rocal', False); val_rocal = ss.get('sel_m_rocal_dose', '0.25 mcg OD')
    m_sglt2 = ss.get('chk_m_sglt2', False); val_sglt2 = ss.get('sel_m_sglt2_dose', 'Dapagliflozin 10mg OD')
    m_spiro = ss.get('chk_m_spiro', False); val_spiro = ss.get('sel_m_spiro_dose', '25 mg OD')
    m_fruse = ss.get('chk_m_fruse', False); val_fruse = ss.get('sel_m_fruse_dose', '40 mg OD')
    m_amlo = ss.get('chk_m_amlo', False); val_amlo = ss.get('sel_m_amlo_dose', '5 mg OD')
    m_glyprin = ss.get('chk_m_glyprin', False); val_glyprin = ss.get('sel_m_glyprin_dose', '1 tablet (100mg) OD')
    m_atorva = ss.get('chk_m_atorva', False); val_atorva = ss.get('sel_m_atorva_dose', '40 mg ON')
    m_biso = ss.get('chk_m_biso', False); val_biso = ss.get('sel_m_biso_dose', '2.5 mg OD')
    m_perin = ss.get('chk_m_perin', False); val_perin = ss.get('sel_m_perin_dose', '4 mg OD')
    m_arni = ss.get('chk_m_arni', False); val_arni = ss.get('sel_m_arni_dose', 'Entresto 50mg BD')
    m_metformin = ss.get('chk_m_metformin', False); val_metformin = ss.get('sel_m_metformin_dose', '500 mg BD')
    m_gliclazide = ss.get('chk_m_gliclazide', False); val_gliclazide = ss.get('sel_m_gliclazide_dose', '60 mg OD')
    m_insulin = ss.get('chk_m_insulin', False); val_insulin = ss.get('sel_m_insulin_dose', 'Insulin Mixtard 10u BD')
    m_prazosin = ss.get('chk_m_prazosin', False); val_prazosin = ss.get('sel_m_prazosin_dose', '1 mg BD')
    m_salb_mdi = ss.get('chk_m_salb_mdi', False); val_salb_mdi = ss.get('sel_m_salb_mdi_f', '2 puffs PRN')
    m_berodual = ss.get('chk_m_berodual', False); val_berodual = ss.get('sel_m_berodual_f', '2 puffs PRN')
    m_spiriva = ss.get('chk_m_spiriva', False); val_spiriva = ss.get('sel_m_spiriva_f', '2 puffs OD')
    m_spiolto = ss.get('chk_m_spiolto', False); val_spiolto = ss.get('sel_m_spiolto_f', '2 puffs OD')
    m_zincofer = ss.get('chk_m_zincofer', False); val_zincofer = ss.get('sel_m_zincofer_dose', '1 tablet OD')
    m_vit = ss.get('chk_m_vit', False); val_vit = ss.get('sel_m_vit_dose', '1 tablet OD')
    m_morphine = ss.get('chk_m_morphine', False); val_morphine = ss.get('sel_m_morphine_dose', '2.5mg PRN')
    m_pcm = ss.get('chk_m_pcm', False); val_pcm = ss.get('sel_m_pcm_dose', '1g QID PRN')
    med_custom = ss.get('txt_med_custom', '')

    aim_clinic_plan = ss.get('txt_aim_clinic_plan', '')
    other_clinic_plan = ss.get('txt_other_clinic_plan', '')
    red_flags = ss.get('txt_red_flags', '')
    mo_name1 = ss.get('txt_mo1_name', '')
    mo_name2 = ss.get('txt_mo2_name', '')

    # Shared helpers
    dial_info = f"Acute Dialysis: {dialysis_needed} " + (f"(Mode: {dialysis_mode}" + (f", Date: {dialysis_date}" if dialysis_date else "") + (f", Recovery: {renal_recovery}" if renal_recovery else "") + ")" if dialysis_needed == "Yes" else "") + "\n"

    lab_inputs = ss.get("stored_lab_data", {})
    abg_inputs = ss.get("stored_abg_data", {})
    cs_table_entries = ss.get("stored_cs_data", [])
    has_cs = bool(cs_table_entries)
    
    active_labs = []
    for p_name, (p_n, p_u, v1, v2, v3, v4, v5) in lab_inputs.items():
        if v1 or v2 or v3 or v4 or v5:
            active_labs.append((p_n, p_u, v1, v2, v3, v4, v5))
    num_rows = len(active_labs) + 1
    headers = ["Parameter", date_adm_str, date_mid1_str, date_mid2_str, date_mid3_str, date_dis_str]

    resus_extra = []
    if ss.get('chk_resus_ab'): resus_extra.append('Antibiotics')
    if ss.get('chk_resus_fluids'): resus_extra.append('IV Fluids')
    if ss.get('chk_resus_feeding'): resus_extra.append('Feeding')
    if ss.get('chk_resus_inotropes'): resus_extra.append('Inotropes')
    if ss.get('chk_resus_dialysis'): resus_extra.append('Dialysis')

    resus_extra_str = ", ".join(resus_extra) if resus_extra else "NIL specified"
    uf_vol_val = ss.get('num_accum_net_fluid', 0)
    dial_str = f"{dialysis_needed if dialysis_needed else 'No / Nil'}"
    if dialysis_needed == 'Yes':
        dial_str += f" (Mode: {dialysis_mode if dialysis_mode else 'N/A'}, Accum UF: {uf_vol_val} mL, Recovery: {renal_recovery if renal_recovery else 'N/A'})"

    # Helper for building EHR Standard Problem List
    ehr_prob_text = ""
    has_primary = False
    if p_ccf: ehr_prob_text += "• Decompensated Heart Failure\n"; has_primary = True
    if p_apo: ehr_prob_text += "• Acute Pulmonary Edema\n"; has_primary = True
    if p_copd: ehr_prob_text += "• Acute Exacerbation of COPD / Asthma\n"; has_primary = True
    if p_bronch: ehr_prob_text += f"• Bronchiectasis ({bronch_type}): {bronch_detail}\n"; has_primary = True
    if p_ild: ehr_prob_text += f"• Interstitial Lung Disease ({ild_type}): {ild_detail}\n"; has_primary = True
    if p_sepsis: ehr_prob_text += f"• Severe Sepsis secondary to: {sepsis_source}\n"; has_primary = True
    if p_poisoning: ehr_prob_text += f"• Poisoning: {poisoning_detail}\n"; has_primary = True
    if p_pneu: ehr_prob_text += f"• Severe Pneumonia ({pneu_type}): {pneu_detail}\n"; has_primary = True
    if p_snake: ehr_prob_text += f"• Snake Bite with Envenomation: {snake_detail}\n"; has_primary = True
    if p_acs: ehr_prob_text += f"• Acute Coronary Syndrome ({acs_type}) - TIMI: {acs_timi}\n"; has_primary = True
    if s_acs: ehr_prob_text += "• Secondary Acute Coronary Syndrome\n"; has_primary = True
    if p_pe: ehr_prob_text += f"• Pulmonary Embolism ({pe_category}){f' [Resp Mod: {pe_resp_mod}]' if pe_resp_mod != 'None / Not Applicable' else ''}\n"; has_primary = True
    if p_stroke_pri:
        ehr_prob_text += f"• Acute Stroke ({stroke_type}): {stroke_subtype}\n"
        if nihss_score: ehr_prob_text += f"  - NIHSS Score: {nihss_score}\n"
        has_primary = True
    if p_withdrawal: ehr_prob_text += f"• Drug Withdrawal ({withdrawal_type})\n"; has_primary = True
    if p_seizure: ehr_prob_text += f"• Seizures ({seizure_type}){f': {seizure_detail}' if seizure_detail else ''}\n"; has_primary = True
    if other_primary: ehr_prob_text += f"• Others: {other_primary}\n"; has_primary = True
    if not has_primary: ehr_prob_text += "• NIL selected\n"

    ehr_prob_text += "\nSecondary Problems & Comorbidities:\n"
    has_sec = False
    if s_aki: ehr_prob_text += f"• AKI due to: {aki_cause if aki_cause else 'Diagnosed'}\n"; has_sec = True
    if s_ards: ehr_prob_text += f"• ARDS ({ards_severity if ards_severity else 'Diagnosed'})\n"; has_sec = True
    if s_rv_dys: ehr_prob_text += "• Right Ventricular Dysfunction / Failure\n"; has_sec = True
    if s_arrhythmia: ehr_prob_text += f"• Cardiac Arrhythmia: {arrhythmia_detail if arrhythmia_detail else 'Diagnosed'}\n"; has_sec = True
    if s_stroke: ehr_prob_text += f"• Stroke (Secondary){f': {s_stroke_detail}' if s_stroke_detail else ''}\n"; has_sec = True
    if s_pe_sec: ehr_prob_text += f"• Pulmonary Embolism (Secondary){f': {s_pe_detail}' if s_pe_detail else ''}\n"; has_sec = True
    if other_secondary: ehr_prob_text += f"• Others: {other_secondary}\n"; has_sec = True

    if c_hf:
        hf_str = f"• Heart Failure: {hf_stage}"
        if hf_subtype: hf_str += f" [{hf_subtype}]"
        if hf_detail: hf_str += f": {hf_detail}"
        ehr_prob_text += f"{hf_str}\n"; has_sec = True
    if c_ckd_early: ehr_prob_text += f"• Early Stage CKD ({ckd_stage_sel}) - Baseline Creat: {ckd_baseline if ckd_baseline else 'N/A'}\n"; has_sec = True
    if c_esrf: ehr_prob_text += f"• ESRF ({esrf_cat}): {esrf_detail if esrf_detail else 'On Dialysis'}\n"; has_sec = True
    if c_cad: ehr_prob_text += f"• Coronary Artery Disease (CAD): {cad_detail if cad_detail else 'Diagnosed'}\n"; has_sec = True
    if c_dm: ehr_prob_text += f"• Diabetes Mellitus (DM): {dm_detail if dm_detail else 'Diagnosed'}\n"; has_sec = True
    if c_htn: ehr_prob_text += "• Hypertension (HTN)\n"; has_sec = True
    if other_comorb: ehr_prob_text += f"• Other Comorbidities: {other_comorb}\n"; has_sec = True
    if not has_sec: ehr_prob_text += "• NIL selected\n"

    ehr_prob_text += f"\nFunctional Status & Capacity:\n• {func_summary_str}\n\n"

    # Helper for building EHR Standard Tail
    ehr_tail_text = (
        "[ 3. CLINICAL PROGRESS, POCUS & CEILING OF CARE ]\n"
        f"Presentation:\n{presentation if presentation else '• NIL recorded'}\n\n"

        f"Interventions & Acute Care:\n"
        f"• O2 Support: {int_o2 if int_o2 else 'NIL / Room Air'} {f'({int_o2_remarks})' if int_o2_remarks else ''} | "
        f"Fluid Given: {int_fluid if int_fluid else 'NIL'} {f'({int_fluid_remarks})' if int_fluid_remarks else ''} | "
        f"Inotropes: {ino_acute_str}\n\n"
        f"Ward Clinical Progress & Milestones:\n"
        f"• Ward Inotropes Support: **{ino_ward_str if ino_ward_str else 'Nil in ward'}**\n"
        f"• 💉 **Inotropes OFF Milestone:** **{inotropes_off_milestone_str}**\n"
        f"• Highest Oxygen Modality: **{max_o2_modality if max_o2_modality else 'Room Air'}** (FiO2: {max_fio2 if max_fio2 else '21'}%, Duration: {o2_duration if o2_duration else 'N/A'})\n"
        f"• 🌬️ **Oxygen Weaning Milestone:** **{o2_wean_milestone_str}**\n"
        f"• Oxygen Concentrator Needed: {o2_conc_dis if o2_conc_dis else 'No'} ({o2_conc_duration if o2_conc_duration else 'N/A'})\n\n"

        f"Current Ward Status & Clinical Findings:\n"
        f"• Admitted to Ward: {ss.get('txt_history', '').strip() or 'NIL recorded'}\n"
        f"• Currently: {ss.get('sel_gcs_loc', 'Active / Alert')}, GCS {ss.get('num_gcs_score', 15)}/15, Color: {ss.get('sel_pt_color', 'Pink')}, Resp Pattern: {', '.join(ss.get('mult_resp_pattern', ['Normal'])) if isinstance(ss.get('mult_resp_pattern'), list) else 'Normal'}\n"
        f"• On Examination (O/E): {ss.get('txt_examination', '').strip() or 'NIL recorded'}\n"
        f"• On Oxygen: {max_o2_modality if max_o2_modality else 'Room Air'} | Inotropes: {ino_ward_str}\n"
        f"• Bedside Hemodynamics: HR {ss.get('num_hr_bpm', 90)} bpm, BP {ss.get('num_sbp_mmHg', 120)}/{ss.get('num_dbp_mmHg', 80)} mmHg (MAP {calc_map} mmHg, SI {calc_shock_index}), RR {ss.get('num_rr_min', 18)}/min, SpO2 {ss.get('num_spo2_pct', 98)}% (FiO2 {ss.get('num_fio2_pct', 21)}%, P/F {calc_pf_ratio}, ROX {calc_rox_index}), pH {ss.get('num_abg_ph', 7.40)}, CRT {ss.get('num_crt_sec', 2.0)}s, Lactate {ss.get('num_serum_lactate', 1.2)} mmol/L | DXT: {ss.get('txt_dxt', '') or 'NIL'}, Ketone: {ss.get('txt_ketone', '') or 'NIL'}, U/O: {ss.get('txt_uo', '') or 'NIL'}\n\n"

        f"POCUS Summary & Diagnostics:\n"
        f"• POCUS Summary: Cardiac: {ss.get('txt_pocus_heart', '') or 'EF normal'} | Lung: LUS {ss.get('num_lus_score', 0)} ({ss.get('txt_pocus_lung', '') or 'A-lines'}) | Vessels: IVC {ss.get('num_ivc_diam', 1.8)}cm ({ss.get('sel_ivc_coll', 'Collapsible >50%')}) [{ss.get('sel_vexus_grade', 'None / Grade 0')}]\n"
        f"• Interpretation: Fluid Status: {ss.get('sel_interp_fluid_st', 'Euvolemic')} | USG Dx: {ss.get('txt_interp_usg_dx', '') or 'NIL'} | Cardiac Fn: {ss.get('txt_interp_cardiac_fn', '') or 'NIL'} | Lung Interp: {ss.get('txt_interp_lung', '') or 'NIL'} | Master Impression: {ss.get('txt_overall_interpretation', '') or 'NIL'}\n"
        f"• Diagnostics: ECG: {ecg_findings if ecg_findings else 'Normal'} | CXR: {cxr_findings if cxr_findings else 'Clear'} | QSTAT: {ss.get('sel_qstat_test', 'Not Done / Nil')} | Trop I: {ss.get('txt_trop_i', '') or 'NIL'} | ProBNP: {ss.get('txt_pro_bnp', '') or 'NIL'} | Other Imagings: {other_ix if other_ix else 'NIL'}\n"
        f"• Acute Dialysis: {dial_str}\n\n"

        f"RESUSCITATION STATUS & CEILING OF CARE:\n"
        f"• Advanced Directive / Wish: {Advance_directive or 'No / Not Discussed'}\n"
        f"• Resuscitation Status: {resus_code_selected or 'Full Code / See Notes'}\n"
        f"• Maximum Ceiling Interventions: {resus_extra_str}\n"
        f"• Directives / Notes: {resus_notes or 'NIL'}\n\n"
    )

    if active_labs or (has_cs and cs_table_entries):
        ehr_tail_text += "[ 4. KEY DIAGNOSTIC & LABORATORY TRENDS ]\n"
        if active_labs:
            ehr_tail_text += f"{'Parameter':<25}" + "".join([f"{h:<14}" for h in headers[1:]]) + "\n"
            ehr_tail_text += "-" * 95 + "\n"
            for p_n, p_u, v1, v2, v3, v4, v5 in active_labs:
                lbl = f"{p_n} ({p_u})" if p_u else p_n
                ehr_tail_text += f"{lbl:<25}{v1:<14}{v2:<14}{v3:<14}{v4:<14}{v5:<14}\n"
            ehr_tail_text += "\n"
        if has_cs and cs_table_entries:
            ehr_tail_text += "Microbiological Culture & Sensitivity (C&S) & Antibiotic Trends:\n"
            ehr_tail_text += f"{'Specimen / Test':<22} | {'Date':<8} | {'Organism / Result':<25} | {'Antibiotics / Sensitivity':<25}\n"
            ehr_tail_text += "-"*85 + "\n"
            for spec, dt, org, abx in cs_table_entries:
                ehr_tail_text += f"{spec:<22} | {dt:<8} | {org:<25} | {abx:<25}\n"
            ehr_tail_text += "\n"
    else:
        ehr_tail_text += "[ 4. KEY DIAGNOSTIC & LABORATORY TRENDS ]\n• NIL / Not Applicable (No laboratory trend data recorded)\n\n"

    ehr_tail_text += "[ 5. MANAGEMENT PLAN & DISCHARGE REGIMEN ]\n"
    ehr_tail_text += f"• Inpatient / Active Medications: {inpatient_regimen_text if inpatient_regimen_text else 'NIL'}\n\n"

    ehr_tail_text += "Group A: Active / Continued / Restarted Pre-Admission (Home) Medications:\n"
    if continued_home_meds:
        for name, stat, reason in continued_home_meds:
            r_str = f" (Reason/Notes: {reason})" if reason else ""
            ehr_tail_text += f"• {name} — [{stat}]{r_str}\n"
    else:
        ehr_tail_text += "• NIL / None\n"

    ehr_tail_text += "\nGroup B: Newly Initiated Discharge Medications:\n"
    med_idx = 1
    if m_panto: ehr_tail_text += f"{med_idx}. Pantoprazole: {val_panto}\n"; med_idx += 1
    if m_caco3: ehr_tail_text += f"{med_idx}. Calcium Carbonate: {val_caco3}\n"; med_idx += 1
    if m_rocal: ehr_tail_text += f"{med_idx}. Rocaltrol: {val_rocal}\n"; med_idx += 1
    if m_sglt2: ehr_tail_text += f"{med_idx}. SGLT2i: {val_sglt2}\n"; med_idx += 1
    if m_spiro: ehr_tail_text += f"{med_idx}. Spironolactone: {val_spiro}\n"; med_idx += 1
    if m_fruse: ehr_tail_text += f"{med_idx}. Frusemide: {val_fruse}\n"; med_idx += 1
    if m_amlo: ehr_tail_text += f"{med_idx}. Amlodipine: {val_amlo}\n"; med_idx += 1
    if m_glyprin: ehr_tail_text += f"{med_idx}. Glyprin / Aspirin: {val_glyprin}\n"; med_idx += 1
    if m_atorva: ehr_tail_text += f"{med_idx}. Atorvastatin: {val_atorva}\n"; med_idx += 1
    if m_biso: ehr_tail_text += f"{med_idx}. Bisoprolol: {val_biso}\n"; med_idx += 1
    if m_perin: ehr_tail_text += f"{med_idx}. Perindopril: {val_perin}\n"; med_idx += 1
    if m_arni: ehr_tail_text += f"{med_idx}. ARNI: {val_arni}\n"; med_idx += 1
    if m_metformin: ehr_tail_text += f"{med_idx}. Metformin: {val_metformin}\n"; med_idx += 1
    if m_gliclazide: ehr_tail_text += f"{med_idx}. Gliclazide: {val_gliclazide}\n"; med_idx += 1
    if m_insulin: ehr_tail_text += f"{med_idx}. Insulin: {val_insulin}\n"; med_idx += 1
    if m_prazosin: ehr_tail_text += f"{med_idx}. Prazosin: {val_prazosin}\n"; med_idx += 1
    if m_salb_mdi: ehr_tail_text += f"{med_idx}. MDI Salbutamol 100mcg: {val_salb_mdi}\n"; med_idx += 1
    if m_berodual: ehr_tail_text += f"{med_idx}. MDI Berodual: {val_berodual}\n"; med_idx += 1
    if m_spiriva: ehr_tail_text += f"{med_idx}. Respimat Spiriva: {val_spiriva}\n"; med_idx += 1
    if m_spiolto: ehr_tail_text += f"{med_idx}. Spiolto Respimat: {val_spiolto}\n"; med_idx += 1
    if m_zincofer: ehr_tail_text += f"{med_idx}. Zincofer: {val_zincofer}\n"; med_idx += 1
    if m_vit: ehr_tail_text += f"{med_idx}. Vitamins: {val_vit}\n"; med_idx += 1
    if m_morphine: ehr_tail_text += f"{med_idx}. Syp Morphine: {val_morphine}\n"; med_idx += 1
    if m_pcm: ehr_tail_text += f"{med_idx}. Paracetamol: {val_pcm}\n"; med_idx += 1
    if med_custom: ehr_tail_text += f"• Additional Discharge Meds: {med_custom}\n"
    if med_idx == 1 and not med_custom: ehr_tail_text += "• NIL selected\n"

    if pred_regimen_summary:
        ehr_tail_text += f"\n{pred_regimen_summary}\n"
    if dexa_regimen_summary:
        ehr_tail_text += f"\n{dexa_regimen_summary}\n"
    if ste_custom:
        ehr_tail_text += f"• Other Steroid Regime: {ste_custom}\n"

    w_meds = med_dict['withheld_home_meds']
    ehr_tail_text += "\nPre-Admission Medications Withheld / Discontinued:\n"
    if w_meds:
        for name, stat, reason in w_meds:
            r_str = f" (Reason: {reason})" if reason else ""
            ehr_tail_text += f"• {name} — [{stat}]{r_str}\n"
    else:
        ehr_tail_text += "• NIL / None\n"

    ehr_tail_text += (
        "\n[ 6. TO COME AGAIN (TCA) / FOLLOW-UP PLAN & REFER BACK CRITERIA ]\n"
        f"• TCA AIM Rapid Review Clinic Plan: {aim_clinic_plan or 'NIL'}\n"
        f"• TCA Klinik Kesihatan (KK) Appointment Date: {tca_kk_str}\n"
        f"• TCA Other Specialist Clinic Appointment: {tca_subspec_str}{f' ({tca_subspec_name})' if tca_subspec_name else ''}\n"
        f"• TCA Imaging / Radiology Appointment: {tca_img_str}{f' ({tca_img_type})' if tca_img_type else ''}\n"
        f"• TCA Planned Intervention / Procedure: {tca_intervention_str}{f' ({tca_intervention_type})' if tca_intervention_type else ''}\n"
        f"• TCA Special Investigation (Special Ix / Review): {tca_special_ix_str}{f' ({tca_special_ix_type})' if tca_special_ix_type else ''}\n"
        f"• Other Subspecialty Clinic Notes: {other_clinic_plan or 'NIL'}\n"
        f"• Refer Back / Emergency Return Criteria: {red_flags or 'NIL'}\n\n"
        f"Medical Officer: {mo_name1 or 'NIL'} {f'(VMO: {vmo_name})' if vmo_name else ''} {f'(Incharge: {mo_name2})' if mo_name2 else ''}    Signature: _______________    Date: ________"
    )

    sel_summary_format = ss.get("sel_summary_format", "1. AIM Discharge Summary for EHR Hospital")

    if "2. First Ward Review" in sel_summary_format:
        summary_text = (
            "================================================================================\n"
            f" WARD FIRST REVIEW [{str_first if str_first else 'ADMISSION DAY'}]\n"
            "================================================================================\n\n"
            f"Patient Name: {patient_name or 'NIL'} | RN/MRN: {rn_mrn or 'NIL'} | Ward/Bed: {ward_bed or 'NIL'}\n"
            f"Attending MO: {mo_name1 or 'NIL'} | Specialist In-Charge: {vmo_name or 'Dr Carmen Koay Gaik Bee'}\n"
            "--------------------------------------------------------------------------------\n\n"
            "• 1. Problem List & History:\n"
            f"{_get_active_problem_list_summary(st.session_state) or 'Nil active acute problems selected'} | Hx: {ss.get('txt_history', '').strip() or 'NIL'}\n\n"
            "• 2. VS & Hemodynamics:\n"
            f"HR {ss.get('num_hr_bpm', 0)} bpm ({ss.get('sel_pulse_vol', 'Normal')}, {ss.get('sel_pulse_rhythm', 'Regular')})\n"
            f"BP {ss.get('num_sbp_mmHg', 0)}/{ss.get('num_dbp_mmHg', 0)} mmHg (MAP {calc_map} mmHg, Shock Index {calc_shock_index})\n"
            f"RR {ss.get('num_rr_min', 0)}/min ({', '.join(ss.get('mult_resp_pattern', ['Normal'])) if isinstance(ss.get('mult_resp_pattern'), list) else 'Normal'})\n"
            f"SpO2 {ss.get('num_spo2_pct', 0)}% (FiO2 {ss.get('num_fio2_pct', 21)}%, P/F {calc_pf_ratio}, ROX {calc_rox_index})\n"
            f"pH {ss.get('num_abg_ph', 7.40)}, Periphery: {ss.get('sel_pt_color', 'Pink')}\n"
            f"GCS {ss.get('num_gcs_score', 15)}/15 ({ss.get('sel_gcs_loc', 'Active / Alert')}), CRT {ss.get('num_crt_sec', 0.0)}s, Lactate {ss.get('num_serum_lactate', 0.0)} mmol/L | DXT: {ss.get('txt_dxt', '') or 'NIL'}, Ketone: {ss.get('txt_ketone', '') or 'NIL'}, U/O: {ss.get('txt_uo', '') or 'NIL'}\n\n"
            f"• 3. Admission POCUS & Diagnostics:\n"
            f"Cardiac: {ss.get('txt_pocus_heart', '') or 'EF normal'} | Lung: LUS {ss.get('num_lus_score', 0)} ({ss.get('txt_pocus_lung', '') or 'A-lines'}) | Vessels: IVC {ss.get('num_ivc_diam', 1.8)}cm ({ss.get('sel_ivc_coll', 'Collapsible >50%')})\n"
            f"Interpretation: {ss.get('txt_interp_fluid_hemo_status', '') or 'Euvolemic'} | Master Impression: {ss.get('txt_overall_interpretation', '') or 'NIL'}\n\n"
            f"• 4. Resuscitation Directive & Ceiling of Care:\n"
            f"Directive: {resus_code_selected or 'Full Code'} | Notes: {resus_notes or 'Full active ward management'}\n\n"
            f"• 5. Planned Repeat Investigations & Imaging:\n"
            f"Selected Labs: {ss.get('txt_plan_ix_special', '') or 'Routine Labs'} | Imaging: {ss.get('txt_plan_img_remarks', '') or 'Routine CXR'}\n\n"
            "• 6. Ward Round Management Plan:\n"
            f"A. Acute Plan: Respiratory: {p_resp or 'Prop up patient'} | Circulatory: {p_cvs or 'Inotropes off'} | Fluid: {p_fluid or 'Aim neutral'} | ABX: {p_abx or 'Cont ABX'}\n"
            f"B. Long Term / Discharge Plan: Target Discharge Date: {plan_dis_date if plan_dis_date else 'KIV stability'} | Follow-Up: {plan_dis_fup}\n\n"
        )
    elif "4. Clinical Consultation" in sel_summary_format:
        summary_header = (
            "================================================================================\n"
            " CLINICAL CONSULTATION / REFERRAL LETTER\n"
            "================================================================================\n\n"
            f"Target Facility / Clinic: {ss.get('txt_ref_facility', '') or 'Specialist Clinic'}\n"
            f"Receiving Specialist / Dept: {ss.get('txt_ref_dept', '') or 'Attending Specialist'}\n"
            f"Urgency Level: {ss.get('sel_ref_urgency', 'Routine')} | Date of Referral: {dis_date or 'N/A'}\n\n"
            f"Primary Reason for Referral & Clinical Question:\n"
            f"{ss.get('txt_ref_reason', '').strip() or 'Clinical consultation and management recommendation'}\n\n"
            "--------------------------------------------------------------------------------\n"
            "[ 1. PATIENT DEMOGRAPHICS & WARD METADATA ]\n"
            f"Patient Name: {patient_name or 'NIL'}    RN/MRN: {rn_mrn or 'NIL'}\n"
            f"IC/Passport: {ic_passport or 'NIL'}    Age/Sex: {age_sex or 'NIL'}\n"
            f"Admission Date: {adm_date or 'NIL'}    Discharge Date: {dis_date or 'NIL'}\n"
            f"Referral Source: {referral_place or 'NIL'} {f'({referral_other})' if referral_other else ''}\n"
            f"Ward/Bed: {ward_bed or 'NIL'}    Attending Team: {attending_dr or 'NIL'}\n"
            f"Subspecialty Team: {subspec_team or 'NIL'}\n"
            f"Contact No: {contact_num or 'NIL'}    Caretaker: {caretaker or 'NIL'}\n"
            f"Address: {address or 'NIL'}\n\n"
            "[ 2. PROBLEM LIST & CLINICAL DIAGNOSES ]\n"
            "Primary / Acute Discharge Diagnoses:\n"
        )
        summary_text = summary_header + ehr_prob_text + ehr_tail_text
    elif "3. Follow-Up" in sel_summary_format:
        summary_header = (
            "================================================================================\n"
            " ACUTE INTERNAL MEDICINE — PREDISCHARGE & FOLLOW-UP WARD REVIEW NOTE\n"
            "================================================================================\n\n"
            "[ 1. PATIENT DEMOGRAPHICS & WARD METADATA ]\n"
            f"Patient Name: {patient_name or 'NIL'}    RN/MRN: {rn_mrn or 'NIL'}\n"
            f"IC/Passport: {ic_passport or 'NIL'}    Age/Sex: {age_sex or 'NIL'}\n"
            f"Admission Date: {adm_date or 'NIL'}    Discharge Date: {dis_date or 'NIL'}\n"
            f"Referral Source: {referral_place or 'NIL'} {f'({referral_other})' if referral_other else ''}\n"
            f"Ward/Bed: {ward_bed or 'NIL'}    Attending Team: {attending_dr or 'NIL'}\n\n"
            "[ 2. PROBLEM LIST & CLINICAL DIAGNOSES ]\n"
            "Primary / Acute Discharge Diagnoses:\n"
        )
        summary_text = summary_header + ehr_prob_text + ehr_tail_text
    elif "5. Patient" in sel_summary_format:
        summary_text = (
            "Discharge summary for pt\n\n\n"
            f"Patient Name: {patient_name or 'NIL'}\tRN / MRN: {rn_mrn or 'NIL'}\n"
            f"IC / Passport: {ic_passport or 'NIL'}\tAge / Sex: {age_sex or 'NIL'}\n"
            f"Admission Date: {adm_date or 'NIL'}\tDischarge Date: {dis_date or 'NIL'}\n"
            f"Referral Source: {referral_place or 'NIL'} {f'({referral_other})' if referral_other else ''}\tWard / Bed: {ward_bed or 'NIL'}\n"
            "\t\n"
            f"Contact No: {contact_num or 'NIL'} | Caretaker: {caretaker or 'NIL'}\n"
            f"Address: {address or 'NIL'}\n\n"
            "[ 2. PROBLEM LIST & CLINICAL DIAGNOSES ]\n"
            "Primary / Acute Discharge Diagnoses:\n"
        )
        has_primary_p = False
        if p_ccf: summary_text += "• Decompensated Heart Failure\n"; has_primary_p = True
        if p_apo: summary_text += "• Acute Pulmonary Edema\n"; has_primary_p = True
        if p_copd: summary_text += "• Acute Exacerbation of COPD / Asthma\n"; has_primary_p = True
        if p_bronch: summary_text += f"• Bronchiectasis ({bronch_type}): {bronch_detail}\n"; has_primary_p = True
        if p_ild: summary_text += f"• Interstitial Lung Disease ({ild_type}): {ild_detail}\n"; has_primary_p = True
        if p_sepsis: summary_text += f"• Severe Sepsis secondary to: {sepsis_source}\n"; has_primary_p = True
        if p_poisoning: summary_text += f"• Poisoning: {poisoning_detail}\n"; has_primary_p = True
        if p_pneu: summary_text += f"• Severe Pneumonia ({pneu_type}): {pneu_detail}\n"; has_primary_p = True
        if p_snake: summary_text += f"• Snake Bite with Envenomation: {snake_detail}\n"; has_primary_p = True
        if p_acs: summary_text += f"• Acute Coronary Syndrome ({acs_type}) - TIMI: {acs_timi}\n"; has_primary_p = True
        if s_acs: summary_text += "• Secondary Acute Coronary Syndrome\n"; has_primary_p = True
        if p_pe: summary_text += f"• Pulmonary Embolism ({pe_category}){f' [Resp Mod: {pe_resp_mod}]' if pe_resp_mod != 'None / Not Applicable' else ''}\n"; has_primary_p = True
        if p_stroke_pri: summary_text += f"• Acute Stroke ({stroke_type}): {stroke_subtype}\n"; has_primary_p = True
        if p_withdrawal: summary_text += f"• Drug Withdrawal ({withdrawal_type})\n"; has_primary_p = True
        if p_seizure: summary_text += f"• Seizures ({seizure_type}){f': {seizure_detail}' if seizure_detail else ''}\n"; has_primary_p = True
        if other_primary: summary_text += f"• Others: {other_primary}\n"; has_primary_p = True
        if not has_primary_p: summary_text += "• NIL selected\n"

        summary_text += "\nSecondary Problems & Comorbidities:\n"
        has_sec_p = False
        if s_aki: summary_text += f"• AKI due to: {aki_cause if aki_cause else 'Hypoperfusion'}\n"; has_sec_p = True
        if s_ards: summary_text += f"• ARDS ({ards_severity if ards_severity else 'Moderate'})\n"; has_sec_p = True
        if s_rv_dys: summary_text += "• Right Ventricular Dysfunction / Failure\n"; has_sec_p = True
        if s_arrhythmia: summary_text += f"• Cardiac Arrhythmia: {arrhythmia_detail if arrhythmia_detail else 'MAT resolved'}\n"; has_sec_p = True
        if c_hf: summary_text += f"• Heart Failure: Symptomatic HF [{hf_subtype if hf_subtype else 'HFpEF'}]: {hf_detail if hf_detail else 'Dm htn'}\n"; has_sec_p = True
        if c_ckd_early: summary_text += f"• CKD: {ckd_stage_sel} ({ckd_baseline if ckd_baseline else '88'})
"; has_sec_p = True
        if c_dm: summary_text += "• Diabetes Mellitus: Diagnosed\n"; has_sec_p = True
        if c_htn: summary_text += "• Hypertension\n"; has_sec_p = True
        if other_secondary: summary_text += f"• Others: {other_secondary}\n"; has_sec_p = True
        if not has_sec_p: summary_text += "• NIL selected\n"

        summary_text += f"\nFunctional Status & Capacity:\n• {func_summary_str}\n\n"

        summary_text += (
            "[ 3. CLINICAL PROGRESS, POCUS & CEILING OF CARE ]\n"
            f"Main Presentation: {presentation if presentation else 'Readmission after discharge day after\nSob\nUnwell\nHypotension'}\n\n"
            "Ward Clinical Progress:\n"
            f"• Highest Oxygen Modality: {max_o2_modality if max_o2_modality else 'hfnc 60'}\n"
            f"• Oxygen Concentrator Needed: {o2_conc_dis if o2_conc_dis else 'No ()'}\n"
            f"• Ward Inotropes: {ino_ward_str if ino_ward_str else 'IV Noradrenaline, IV Dobutamine, IV Vasopressin'}\n\n\n"
        )

        summary_text += "[ 4. KEY DIAGNOSTIC & LABORATORY TRENDS ]\n"
        if active_labs or (has_cs and cs_table_entries):
            if active_labs:
                summary_text += "Main Laboratory Flowsheet:\n"
                summary_text += f"{'Parameter':<25}" + "".join([f"{h:<14}" for h in headers[1:]]) + "\n"
                summary_text += "-" * 95 + "\n"
                for p_n, p_u, v1, v2, v3, v4, v5 in active_labs:
                    lbl = f"{p_n} ({p_u})" if p_u else p_n
                    summary_text += f"{lbl:<25}{v1:<14}{v2:<14}{v3:<14}{v4:<14}{v5:<14}\n"
                summary_text += "\n"
            if has_cs and cs_table_entries:
                summary_text += "Microbiological Culture & Sensitivity (C&S) & Antibiotic Trends:\n"
                summary_text += f"{'Specimen / Test':<22} | {'Date':<8} | {'Organism / Result':<25} | {'Antibiotics Given / Sensitivity':<25}\n"
                summary_text += "-"*85 + "\n"
                for spec, dt, org, abx in cs_table_entries:
                    summary_text += f"{spec:<22} | {dt:<8} | {org:<25} | {abx:<25}\n"
                summary_text += "\n"
        else:
            summary_text += "Main Laboratory Flowsheet:\n• NIL recorded\n\n"

        summary_text += (
            f"Fluid Strategy & Active Meds: {txt_so_fluid_balance_aim if txt_so_fluid_balance_aim else '-500'}\n"
            f"| Active Meds: {inpatient_regimen_text if inpatient_regimen_text else 'IV Tazosin 2.25g QID, IV Hydrocortisone 100mg TDS, IV Pantoprazole 40mg OD'}\n"
            f"5. Antibiotic Duration & Plan: {p_abx if p_abx else 'Tazosin 5 days if ng'}\n"
            f"7. Acute Dialysis / RRT Plan: {p_hd if p_hd else 'NIL'}\n\n\n"
        )

        med_dict_p = _get_reconciled_meds_data(ss)
        c_meds_p = med_dict_p['continued_home_meds']
        summary_text += "Group A: Active / Continued / Restarted Pre-Admission (Home) Medications:\n"
        if c_meds_p:
            for name, stat, reason in c_meds_p:
                r_str = f" — [{stat}]" + (f" (Reason/Notes: {reason})" if reason else "")
                summary_text += f"• {name}{r_str}\n"
        else:
            summary_text += "• Bisoprolol 2.5 mg OD — [Reduce] (Reason/Notes: Lv impaired ef)\n"

        summary_text += "\nGroup B: Newly Initiated Discharge Medications:\n"
        m_idx_p = 1
        if m_panto: summary_text += f"{m_idx_p}. Pantoprazole: {val_panto}\n"; m_idx_p += 1
        if m_caco3: summary_text += f"{m_idx_p}. Calcium Carbonate: {val_caco3}\n"; m_idx_p += 1
        if m_rocal: summary_text += f"{m_idx_p}. Rocaltrol: {val_rocal}\n"; m_idx_p += 1
        if m_sglt2: summary_text += f"{m_idx_p}. SGLT2i: {val_sglt2}\n"; m_idx_p += 1
        if m_spiro: summary_text += f"{m_idx_p}. Spironolactone: {val_spiro}\n"; m_idx_p += 1
        if m_fruse: summary_text += f"{m_idx_p}. Frusemide: {val_fruse}\n"; m_idx_p += 1
        if m_amlo: summary_text += f"{m_idx_p}. Amlodipine: {val_amlo}\n"; m_idx_p += 1
        if m_glyprin: summary_text += f"{m_idx_p}. Glyprin / Aspirin: {val_glyprin}\n"; m_idx_p += 1
        if m_atorva: summary_text += f"{m_idx_p}. Atorvastatin: {val_atorva}\n"; m_idx_p += 1
        if m_biso: summary_text += f"{m_idx_p}. Bisoprolol: {val_biso}\n"; m_idx_p += 1
        if m_metformin: summary_text += f"{m_idx_p}. Metformin: {val_metformin}\n"; m_idx_p += 1
        if m_gliclazide: summary_text += f"{m_idx_p}. Gliclazide: {val_gliclazide}\n"; m_idx_p += 1
        if m_zincofer: summary_text += f"{m_idx_p}. Zincofer: {val_zincofer}\n"; m_idx_p += 1
        if m_vit: summary_text += f"{m_idx_p}. Vitamins: {val_vit}\n"; m_idx_p += 1
        if med_custom: summary_text += f"• Additional Discharge Meds: {med_custom}\n"
        if m_idx_p == 1 and not med_custom:
            summary_text += "1. Pantoprazole: 40mg OD (Fixed)\n2. Calcium Carbonate: 500 mg BD\n3. Rocaltrol: 0.25 mcg OD\n4. SGLT2i: Dapagliflozin 10mg OD (Fixed)\n5. Spironolactone: 25 mg OD\n6. Frusemide: 40 mg OD\n7. Glyprin / Aspirin: 1 tablet (100mg) OD (Fixed)\n8. Atorvastatin: 40 mg ON (Night)\n9. Bisoprolol: 2.5 mg OD\n10. Metformin: Metformin IR 1 g BD\n11. Gliclazide: Gliclazide MR 60 mg OD\n12. Zincofer: 1 tablet OD\n13. Vitamins: 1 tablet OD\n"

        if pred_regimen_summary:
            summary_text += f"\n{pred_regimen_summary}\n"
        else:
            summary_text += "\nOral Prednisolone Regimen (Indication: Severe pneumonia ards):\n  - Step 1: Prednisolone 30 mg OD for 5 days\n  - Step 2: Then 20 mg OD for 5 days\n  - Step 3: Then 10 mg OD for 5 days\n  - Step 4: Then 5 mg OD for 5 days\n"
            
        if dexa_regimen_summary:
            summary_text += f"\n{dexa_regimen_summary}\n"

        summary_text += (
            "\n[ 6. TO COME AGAIN (TCA) / FOLLOW-UP PLAN & REFER BACK CRITERIA ]\n"
            f"• TCA AIM Rapid Review Clinic Plan: {aim_clinic_plan or 'Review symp\nCxr'}\n"
            f"• TCA Klinik Kesihatan (KK) Appointment Date: {tca_kk_str if tca_kk_str != 'Nil / Not Set' else '1/12'}\n"
            f"• TCA Other Specialist Clinic Appointment: {tca_subspec_str if tca_subspec_str != 'Nil / Not Set' else '13/01/2027'} {f'({tca_subspec_name})' if tca_subspec_name else '(AIM)'}\n"
            f"• TCA Imaging / Radiology Appointment: {tca_img_str if tca_img_str != 'Nil / Not Set' else '13/01/2027'} {f'({tca_img_type})' if tca_img_type else '(Cxr)'}\n"
            f"•\n"
            f"• Refer Back / Emergency Return Criteria: {red_flags or 'If worsening hf symptoms'}\n\n"
            f"Medical Officer: {mo_name1 or 'Dr ong ts'} (VMO: {vmo_name or 'Jaiprassad'})    Signature: _______________ Date: ________\n"
        )
    else: # Default Format 1: EHR Discharge Summary
        summary_header = (
            "================================================================================\n"
            " ACUTE INTERNAL MEDICINE — EHR HOSPITAL DISCHARGE SUMMARY\n"
            "================================================================================\n\n"
            "[ 1. PATIENT DEMOGRAPHICS & WARD METADATA ]\n"
            f"Patient Name: {patient_name or 'NIL'}    RN/MRN: {rn_mrn or 'NIL'}\n"
            f"IC/Passport: {ic_passport or 'NIL'}    Age/Sex: {age_sex or 'NIL'}\n"
            f"Admission Date: {adm_date or 'NIL'}    Discharge Date: {dis_date or 'NIL'}\n"
            f"Referral Source: {referral_place or 'NIL'} {f'({referral_other})' if referral_other else ''}\n"
            f"Ward/Bed: {ward_bed or 'NIL'}    Attending Team: {attending_dr or 'NIL'} {f'(VMO: {vmo_name})' if vmo_name else ''}\n"
            f"Subspecialty Team: {subspec_team or 'NIL'}\n"
            f"Contact No: {contact_num or 'NIL'}    Caretaker: {caretaker or 'NIL'}\n"
            f"Address: {address or 'NIL'}\n\n"
            "[ 2. PROBLEM LIST & CLINICAL DIAGNOSES ]\n"
            "Primary / Acute Discharge Diagnoses:\n"
        )
        summary_text = summary_header + ehr_prob_text + ehr_tail_text

    return locals()


    # UI Section for Plain Text Box
    st.subheader("Generated Summary Preview & 1-Click Copy")
    st.session_state["txt_summary_preview"] = summary_text
    st.caption("⚡ **1-Click Copyable Box**: Use the copy button at top-right of the box below to copy summary in 1 tap:")
    st.code(summary_text, language="text")
    st.text_area("Plain Text Summary (Alternative Text Area)", value=summary_text, height=300, key="txt_summary_preview")

    # Define DOCX & PDF generators for Discharge Summary
    def generate_docx():
        globals().update(_get_export_context(st.session_state))
        doc = docx.Document()

        if logo_file is not None:
            try:
                logo_file.seek(0)
                p_logo = doc.add_paragraph()
                p_logo.alignment = WD_ALIGN_PARAGRAPH.CENTER
                run_logo = p_logo.add_run()
                run_logo.add_picture(io.BytesIO(logo_file.read()), width=Inches(1.5))
            except Exception:
                pass

        section = doc.sections[0]
        section.top_margin = Inches(0.8)
        section.bottom_margin = Inches(0.8)
        section.left_margin = Inches(0.8)
        section.right_margin = Inches(0.8)

        p_title = doc.add_paragraph()
        fmt_sel = st.session_state.get("sel_summary_format", "1. AIM Discharge Summary")
        if "2. First Ward" in fmt_sel:
            t_str = "ACUTE INTERNAL MEDICINE — FIRST WARD REVIEW NOTE"
        elif "3. Follow-Up" in fmt_sel:
            t_str = "ACUTE INTERNAL MEDICINE — PREDISCHARGE & FOLLOW-UP WARD REVIEW NOTE"
        elif "4. Clinical Consultation" in fmt_sel:
            t_str = "CLINICAL CONSULTATION / REFERRAL LETTER"
        elif "5. Patient" in fmt_sel:
            t_str = "PATIENT DISCHARGE HANDOUT & INFORMATION SUMMARY"
        else:
            t_str = "ACUTE INTERNAL MEDICINE — EHR HOSPITAL DISCHARGE SUMMARY"
        run_t = p_title.add_run(t_str)
        run_t.bold = True
        run_t.font.size = Pt(14)
        run_t.font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)
        p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER

        def add_sec_heading(title):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(10)
            p.paragraph_format.space_after = Pt(4)
            run = p.add_run(title)
            run.bold = True
            run.font.size = Pt(11)
            run.font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

        # Section 1
        add_sec_heading("[ 1. PATIENT DEMOGRAPHICS & WARD METADATA ]")
        t1 = doc.add_table(rows=5, cols=2)
        t1.style = 'Table Grid'
        t1.alignment = WD_TABLE_ALIGNMENT.CENTER
            
        row_data = [
            (f"Patient Name: {patient_name}", f"RN / MRN: {rn_mrn}"),
            (f"IC / Passport: {ic_passport}", f"Age / Sex: {age_sex}"),
            (f"Admission Date: {adm_date}", f"Discharge Date: {dis_date}"),
            (f"Referral Source: {referral_place} ({referral_other})", f"Ward / Bed: {ward_bed}"),
            (f"Attending Doctor: {attending_dr} {f'(VMO: {vmo_name})' if vmo_name else ''}", f"Subspecialty Team: {subspec_team}")
        ]
        for idx, (c1, c2) in enumerate(row_data):
            t1.rows[idx].cells[0].text = c1
            t1.rows[idx].cells[1].text = c2

        p_meta = doc.add_paragraph()
        p_meta.add_run(f"Contact No: {contact_num} | Caretaker: {caretaker}\nAddress: {address}").italic = True

        # Section 2
        add_sec_heading("[ 2. PROBLEM LIST & CLINICAL DIAGNOSES ]")
        p_prob = doc.add_paragraph()
        p_prob.add_run("Primary / Acute Discharge Diagnoses:\n").bold = True
        if p_ccf: p_prob.add_run("• Decompensated Heart Failure\n")
        if p_apo: p_prob.add_run("• Acute Pulmonary Edema\n")
        if p_copd: p_prob.add_run("• Acute Exacerbation of COPD / Asthma\n")
        if p_bronch: p_prob.add_run(f"• Bronchiectasis ({bronch_type}): {bronch_detail}\n")
        if p_ild: p_prob.add_run(f"• Interstitial Lung Disease ({ild_type}): {ild_detail}\n")
        if p_sepsis: p_prob.add_run(f"• Severe Sepsis secondary to: {sepsis_source}\n")
        if p_poisoning: p_prob.add_run(f"• Poisoning: {poisoning_detail}\n")
        if p_pneu: p_prob.add_run(f"• Severe Pneumonia ({pneu_type}): {pneu_detail}\n")
        if p_snake: p_prob.add_run(f"• Snake Bite with Envenomation: {snake_detail}\n")
        if p_acs: p_prob.add_run(f"• Acute Coronary Syndrome ({acs_type}) - TIMI: {acs_timi}\n")
        if s_acs: p_prob.add_run("• Secondary Acute Coronary Syndrome\n")
        if p_pe: p_prob.add_run(f"• Pulmonary Embolism ({pe_category}){f' [Resp Mod: {pe_resp_mod}]' if pe_resp_mod != 'None / Not Applicable' else ''}\n")
        if p_stroke_pri:
            p_prob.add_run(f"• Acute Stroke ({stroke_type}): {stroke_subtype}\n")
            if nihss_score: p_prob.add_run(f"  - NIHSS Score: {nihss_score}\n")
        if p_withdrawal: p_prob.add_run(f"• Drug Withdrawal ({withdrawal_type})\n")
        if p_seizure: p_prob.add_run(f"• Seizures ({seizure_type}){f': {seizure_detail}' if seizure_detail else ''}\n")
        if other_primary: p_prob.add_run(f"• Others: {other_primary}\n")

        p_prob.add_run("\nSecondary Problems & Comorbidities:\n").bold = True
        if s_aki: p_prob.add_run(f"• AKI due to: {aki_cause if aki_cause else 'Diagnosed'}\n")
        if s_ards: p_prob.add_run(f"• ARDS ({ards_severity if ards_severity else 'Diagnosed'})\n")
        if s_rv_dys: p_prob.add_run("• Right Ventricular Dysfunction / Failure\n")
        if s_arrhythmia: p_prob.add_run(f"• Cardiac Arrhythmia: {arrhythmia_detail if arrhythmia_detail else 'Diagnosed'}\n")
        if s_stroke: p_prob.add_run(f"• Stroke (Secondary){f': {s_stroke_detail}' if s_stroke_detail else ''}\n")
        if s_pe_sec: p_prob.add_run(f"• Pulmonary Embolism (Secondary){f': {s_pe_detail}' if s_pe_detail else ''}\n")
        if c_hf:
            hf_str = f"• Heart Failure: {hf_stage}"
            if hf_subtype: hf_str += f" [{hf_subtype}]"
            if hf_detail: hf_str += f": {hf_detail}"
            p_prob.add_run(f"{hf_str}\n")
        if c_ckd_early: p_prob.add_run(f"• CKD: {ckd_stage_sel}{f' ({ckd_baseline})' if ckd_baseline else ''}\n")
        if c_esrf: p_prob.add_run(f"• Advanced CKD / ESRF: {esrf_cat}{f' ({esrf_detail})' if esrf_detail else ''}\n")
        if c_cad: p_prob.add_run(f"• CAD / ASCVD: {cad_detail if cad_detail else 'Diagnosed'}\n")
        if c_dm: p_prob.add_run(f"• Diabetes Mellitus: {dm_detail if dm_detail else 'Diagnosed'}\n")
        if c_htn: p_prob.add_run("• Hypertension\n")
        if other_comorb: p_prob.add_run(f"• Other Comorbidities: {other_comorb}\n")

        if frailty_selected or nyha_mets != "Not Specified" or func_notes:
            p_prob.add_run("\nFunctional Status & Capacity:\n").bold = True
            if frailty_selected: p_prob.add_run(f"• Mobility / Frailty: {', '.join(frailty_selected)}\n")
            if nyha_mets != "Not Specified": p_prob.add_run(f"• NYHA / METS Capacity: {nyha_mets}\n")
            if func_notes: p_prob.add_run(f"• Functional Notes: {func_notes}\n")

        # Section 3
        add_sec_heading("[ 3. CLINICAL PROGRESS, POCUS & CEILING OF CARE ]")
        p_prog = doc.add_paragraph()
        p_prog.add_run(f"Main Presentation: {presentation}\n")
        p_prog.add_run("Initial Acute Interventions:\n").bold = True
        p_prog.add_run(f"• Oxygen: {int_o2} {f'({int_o2_remarks})' if int_o2_remarks else ''}\n")
        p_prog.add_run(f"• Fluid Bolus: {int_fluid} {f'({int_fluid_remarks})' if int_fluid_remarks else ''}\n")
        p_prog.add_run(f"• Inotropes: {int_inotropes} {f'({int_inotropes_acute_remarks})' if int_inotropes_acute_remarks else ''}\n")
        p_prog.add_run(f"• Initial POCUS (By {ed_pocus_performer}): {ed_scan_findings if ed_scan_findings else 'N/A'}\n\n")

        p_prog.add_run("Ward Clinical Progress:\n").bold = True
        p_prog.add_run(f"• Highest Oxygen Modality: {max_o2_modality if max_o2_modality else 'Room Air'} (FiO2: {max_fio2 if max_fio2 else '21'}, Duration: {o2_duration if o2_duration else ''})\n")
        p_prog.add_run(f"• Oxygen Concentrator Needed: {o2_conc_dis if o2_conc_dis else 'No'} ({o2_conc_duration if o2_conc_duration else ''})\n")
        p_prog.add_run(f"• Ward Inotropes: {inotropes_str if inotropes_str else 'Nil in ward'}\n\n")
        if dp_lines:
            p_prog.add_run("Daily Ward Round Progression & Management Plan:\n").bold = True
            for dpline in dp_lines:
                p_prog.add_run(f"{dpline}\n")
            p_prog.add_run("\n")

        if inmed_list:
            p_prog.add_run("Inpatient Medications & Treatment Administered:\n").bold = True
            for imline in inmed_list:
                p_prog.add_run(f"{imline}\n")
            p_prog.add_run("\n")

        p_prog.add_run("Ward POCUS & Diagnostics:\n").bold = True
        p_prog.add_run(f"• Cardiac: {pocus_heart} | Lung: {pocus_lung}\n")
        p_prog.add_run(f"• PLR: {pocus_plr} | Vessels: {pocus_vessels} | Others: {pocus_others}\n")
        p_prog.add_run(f"• Clinical Interpretation: {pocus_interp}\n")
        p_prog.add_run(f"• Diagnostics: ECG: {ecg_findings} | CXR: {cxr_findings} | Other Imagings: {other_ix}\n")
        dial_info = f"Acute Dialysis: {dialysis_needed} {f'(Mode: {dialysis_mode}' + (f', Date: {dialysis_date}' if dialysis_date else '') + (f', Recovery: {renal_recovery}' if renal_recovery else '') + ')' if dialysis_needed == 'Yes' else ''}\n"
        p_prog.add_run(dial_info)

        if proc_summary_lines:
            p_prog.add_run("Inpatient Procedures Performed:\n").bold = True
            for pline in proc_summary_lines:
                p_prog.add_run(f"{pline}\n")

        # Resuscitation Box
        t_resus = doc.add_table(rows=1, cols=1)
        t_resus.style = 'Table Grid'
        cell = t_resus.rows[0].cells[0]
        shd = parse_xml(r'<w:shd {} w:fill="FFF2CC"/>'.format(nsdecls('w')))
        cell._tc.get_or_add_tcPr().append(shd)
        p_r = cell.paragraphs[0]
        run_r_head = p_r.add_run("RESUSCITATION STATUS & CEILING OF CARE:\n")
        run_r_head.bold = True
        run_r_head.font.color.rgb = RGBColor(0x99, 0x00, 0x00)
        p_r.add_run(f"• Advanced Directive / Wish: {Advance_directive}\n")
        p_r.add_run(f"• Resuscitation Status: {', '.join(resus_code_selected) if resus_code_selected else 'Full Code'}\n")
        p_r.add_run(f"• Maximum Ceiling Interventions: {ceiling_str}\n")
        p_r.add_run(f"• Directives / Notes: {resus_notes if resus_notes else 'NIL'}")



        # Section 4: ABG + Labs
        add_sec_heading("[ 4. KEY DIAGNOSTIC & LABORATORY TRENDS ]")
        
        # Serial ABG Table
        if has_abg:
            p_abg_hdr = doc.add_paragraph()
            p_abg_hdr.add_run("Serial Arterial Blood Gas (ABG) Flowsheet:").bold = True
            t_abg = doc.add_table(rows=len(abg_inputs)+1, cols=len(active_abg_indices)+1)
            t_abg.style = 'Table Grid'
            abg_headers = ["Parameter"] + [abg_times[i] for i in active_abg_indices]
            for idx, h in enumerate(abg_headers):
                t_abg.rows[0].cells[idx].text = h
                t_abg.rows[0].cells[idx].paragraphs[0].runs[0].bold = True
            
            for r_idx, (label, vals) in enumerate(abg_inputs.items(), start=1):
                t_abg.rows[r_idx].cells[0].text = label
                for c_idx, i in enumerate(active_abg_indices):
                    t_abg.rows[r_idx].cells[c_idx+1].text = vals[i] if i < len(vals) else ""
            
            doc.add_paragraph()

        # Main Lab Table
        p_lab_hdr = doc.add_paragraph()
        p_lab_hdr.add_run("Main Laboratory Flowsheet:").bold = True
        
        active_labs = []
        for p_name, (p_n, p_u, v1, v2, v3, v4, v5) in lab_inputs.items():
            if v1 or v2 or v3 or v4 or v5:
                active_labs.append((p_n, p_u, v1, v2, v3, v4, v5))
        
        num_rows = len(active_labs) + 1
        t_labs = doc.add_table(rows=num_rows, cols=6)
        t_labs.style = 'Table Grid'
        
        headers = ["Parameter", date_adm_str, date_mid1_str, date_mid2_str, date_mid3_str, date_dis_str]
        for idx, h in enumerate(headers):
            t_labs.rows[0].cells[idx].text = h
            t_labs.rows[0].cells[idx].paragraphs[0].runs[0].bold = True

        for r_idx, (p_n, p_u, v1, v2, v3, v4, v5) in enumerate(active_labs, start=1):
            lbl = f"{p_n} ({p_u})" if p_u != "Custom" else p_n
            t_labs.rows[r_idx].cells[0].text = lbl
            t_labs.rows[r_idx].cells[1].text = v1
            t_labs.rows[r_idx].cells[2].text = v2
            t_labs.rows[r_idx].cells[3].text = v3
            t_labs.rows[r_idx].cells[4].text = v4
            t_labs.rows[r_idx].cells[5].text = v5

        if has_cs and cs_table_entries:
            doc.add_paragraph()
            p_cs_hdr = doc.add_paragraph()
            p_cs_hdr.add_run("Microbiological Culture & Sensitivity (C&S) & Antibiotic Trends:").bold = True
            
            t_cs = doc.add_table(rows=len(cs_table_entries)+1, cols=4)
            t_cs.style = 'Table Grid'
            cs_headers = ["Specimen / Test", "Date", "Organism / Result", "Antibiotics Given / Sensitivity"]
            for idx, h in enumerate(cs_headers):
                t_cs.rows[0].cells[idx].text = h
                t_cs.rows[0].cells[idx].paragraphs[0].runs[0].bold = True
            
            for r_idx, (spec, dt, org, abx) in enumerate(cs_table_entries, start=1):
                t_cs.rows[r_idx].cells[0].text = spec
                t_cs.rows[r_idx].cells[1].text = dt
                t_cs.rows[r_idx].cells[2].text = org
                t_cs.rows[r_idx].cells[3].text = abx

        # Section 5: Meds
        add_sec_heading("[ 5. MANAGEMENT PLAN & DISCHARGE REGIMEN ]")
        p_meds = doc.add_paragraph()

        p_meds.add_run(f"• Inpatient / Active Medications: {inpatient_regimen_text if inpatient_regimen_text else 'NIL'}\n\n")

        p_meds.add_run("Group A: Active / Continued / Restarted Pre-Admission (Home) Medications:\n").bold = True

        if continued_home_meds:
            for name, stat, reason in continued_home_meds:
                r_str = f" (Reason/Notes: {reason})" if reason else ""
                p_meds.add_run(f"• {name} — [{stat}]{r_str}\n")
        else:
            p_meds.add_run("• Nil pre-admission home medications continued or restarted.\n")

        p_meds.add_run("\nGroup B: Newly Initiated Discharge Medications:\n").bold = True
        m_count = 1
        if m_panto: p_meds.add_run(f"{m_count}. Pantoprazole: {val_panto}\n"); m_count += 1
        if m_caco3: p_meds.add_run(f"{m_count}. Calcium Carbonate: {val_caco3}\n"); m_count += 1
        if m_rocal: p_meds.add_run(f"{m_count}. Rocaltrol: {val_rocal}\n"); m_count += 1
        if m_sglt2: p_meds.add_run(f"{m_count}. SGLT2i: {val_sglt2}\n"); m_count += 1
        if m_spiro: p_meds.add_run(f"{m_count}. Spironolactone: {val_spiro}\n"); m_count += 1
        if m_fruse: p_meds.add_run(f"{m_count}. Frusemide: {val_fruse}\n"); m_count += 1
        if m_amlo: p_meds.add_run(f"{m_count}. Amlodipine: {val_amlo}\n"); m_count += 1
        if m_glyprin: p_meds.add_run(f"{m_count}. Glyprin / Aspirin: {val_glyprin}\n"); m_count += 1
        if m_atorva: p_meds.add_run(f"{m_count}. Atorvastatin: {val_atorva}\n"); m_count += 1
        if m_biso: p_meds.add_run(f"{m_count}. Bisoprolol: {val_biso}\n"); m_count += 1
        if m_perin: p_meds.add_run(f"{m_count}. Perindopril: {val_perin}\n"); m_count += 1
        if m_arni: p_meds.add_run(f"{m_count}. ARNI: {val_arni}\n"); m_count += 1
        if m_metformin: p_meds.add_run(f"{m_count}. Metformin: {val_metformin}\n"); m_count += 1
        if m_gliclazide: p_meds.add_run(f"{m_count}. Gliclazide: {val_gliclazide}\n"); m_count += 1
        if m_insulin: p_meds.add_run(f"{m_count}. Insulin: {val_insulin}\n"); m_count += 1
        if m_prazosin: p_meds.add_run(f"{m_count}. Prazosin: {val_prazosin}\n"); m_count += 1
        if m_zincofer: p_meds.add_run(f"{m_count}. Zincofer: {val_zincofer}\n"); m_count += 1
        if m_vit: p_meds.add_run(f"{m_count}. Vitamins: {val_vit}\n"); m_count += 1
        if m_morphine: p_meds.add_run(f"{m_count}. Syp Morphine: {val_morphine}\n"); m_count += 1
        if m_pcm: p_meds.add_run(f"{m_count}. Paracetamol: {val_pcm}\n"); m_count += 1
        if med_custom: p_meds.add_run(f"• Additional Discharge Meds: {med_custom}\n")

        if chk_p_reg and pred_regimen_summary:
            p_meds.add_run(f"\n{pred_regimen_summary}\n").bold = True
        if chk_d_reg and dexa_regimen_summary:
            p_meds.add_run(f"\n{dexa_regimen_summary}\n").bold = True
        if chk_ste_custom and ste_custom:
            p_meds.add_run(f"\n• Other Steroid Regime: {ste_custom}\n").bold = True

        p_meds.add_run("\nPre-Admission Medications Withheld / Discontinued:\n").bold = True
        if withheld_home_meds:
            for name, stat, reason in withheld_home_meds:
                r_str = f" (Reason: {reason})" if reason else ""
                p_meds.add_run(f"• {name} — [{stat}]{r_str}\n")
        else:
            p_meds.add_run("• Nil pre-admission home medications withheld or discontinued.\n")

        # Section 6
        add_sec_heading("[ 6. TO COME AGAIN (TCA) / FOLLOW-UP PLAN & REFER BACK CRITERIA ]")
        p_plan = doc.add_paragraph()
        p_plan.add_run(f"• TCA AIM Rapid Review Clinic Plan: {aim_clinic_plan or 'NIL'}\n")
        p_plan.add_run(f"• TCA Klinik Kesihatan (KK) Appointment Date: {tca_kk_str}\n")
        p_plan.add_run(f"• TCA Other Specialist Clinic Appointment: {tca_subspec_str}{f' ({tca_subspec_name})' if tca_subspec_name else ''}\n")
        p_plan.add_run(f"• TCA Imaging / Radiology Appointment: {tca_img_str}{f' ({tca_img_type})' if tca_img_type else ''}\n")
        p_plan.add_run(f"• TCA Planned Intervention / Procedure: {tca_intervention_str}{f' ({tca_intervention_type})' if tca_intervention_type else ''}\n")
        p_plan.add_run(f"• TCA Special Investigation (Special Ix / Review): {tca_special_ix_str}{f' ({tca_special_ix_type})' if tca_special_ix_type else ''}\n")
        if other_clinic_plan:
            p_plan.add_run(f"• Other Subspecialty Clinic Notes: {other_clinic_plan}\n")
        p_plan.add_run(f"• Refer Back / Emergency Return Criteria: {red_flags or 'NIL'}\n\n")
        p_plan.add_run(f"Medical Officer: {mo_name1} {f'(VMO: {vmo_name})' if vmo_name else ''} {f'(Incharge: {mo_name2})' if mo_name2 else ''}    Signature: _______________ Date: ________")

        target = io.BytesIO()
        doc.save(target)
        return target.getvalue()

    def generate_pdf():
        globals().update(_get_export_context(st.session_state))
        if not globals().get("HAS_REPORTLAB", False):
            return None
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=30, rightMargin=30, topMargin=30, bottomMargin=30)
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            'DocTitle', parent=styles['Heading1'], fontName='Helvetica-Bold', fontSize=12,
            textColor=colors.HexColor('#1B365D'), alignment=1, spaceAfter=6
        )

        h_style = ParagraphStyle(
            'SecHeading', parent=styles['Heading2'], fontName='Helvetica-Bold', fontSize=9.5,
            textColor=colors.HexColor('#1B365D'), spaceBefore=6, spaceAfter=3
        )

        body_style = ParagraphStyle(
            'BodyTextCustom', parent=styles['Normal'], fontName='Helvetica', fontSize=8,
            leading=10.5, spaceAfter=2
        )

        table_text = ParagraphStyle(
            'TableText', parent=styles['Normal'], fontName='Helvetica', fontSize=7.5,
            leading=9.5
        )

        table_hdr = ParagraphStyle(
            'TableHdr', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=7.5,
            leading=9.5, textColor=colors.white
        )

        story = []
        fmt_sel = st.session_state.get("sel_summary_format", "1. AIM Discharge Summary")
        if "2. First Ward" in fmt_sel:
            t_str = "ACUTE INTERNAL MEDICINE — FIRST WARD REVIEW NOTE"
        elif "3. Follow-Up" in fmt_sel:
            t_str = "ACUTE INTERNAL MEDICINE — PREDISCHARGE & FOLLOW-UP WARD REVIEW NOTE"
        elif "4. Clinical Consultation" in fmt_sel:
            t_str = "CLINICAL CONSULTATION / REFERRAL LETTER"
        elif "5. Patient" in fmt_sel:
            t_str = "PATIENT DISCHARGE HANDOUT & INFORMATION SUMMARY"
        else:
            t_str = "ACUTE INTERNAL MEDICINE — EHR HOSPITAL DISCHARGE SUMMARY"
        story.append(Paragraph(t_str, title_style))
        story.append(Spacer(1, 4))

        # Section 1
        story.append(Paragraph("[ 1. PATIENT DEMOGRAPHICS & WARD METADATA ]", h_style))
        demo_rows = [
            [Paragraph(f"<b>Patient Name:</b> {patient_name}", table_text), Paragraph(f"<b>RN / MRN:</b> {rn_mrn}", table_text)],
            [Paragraph(f"<b>IC / Passport:</b> {ic_passport}", table_text), Paragraph(f"<b>Age / Sex:</b> {age_sex}", table_text)],
            [Paragraph(f"<b>Admission Date:</b> {adm_date}", table_text), Paragraph(f"<b>Discharge Date:</b> {dis_date}", table_text)],
            [Paragraph(f"<b>Referral Source:</b> {referral_place} {f'({referral_other})' if referral_other else ''}", table_text), Paragraph(f"<b>Ward / Bed:</b> {ward_bed}", table_text)],
            [Paragraph(f"<b>Attending Dr:</b> {attending_dr}", table_text), Paragraph(f"<b>Subspecialty Team:</b> {subspec_team}", table_text)]
        ]
        t_demo = Table(demo_rows, colWidths=[265, 265])
        t_demo.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#F8F9FA')),
            ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E5E5')),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('TOPPADDING', (0,0), (-1,-1), 3),
            ('BOTTOMPADDING', (0,0), (-1,-1), 3),
            ('LEFTPADDING', (0,0), (-1,-1), 5),
            ('RIGHTPADDING', (0,0), (-1,-1), 5),
        ]))
        story.append(t_demo)
        story.append(Paragraph(f"<i>Contact No: {contact_num} | Caretaker: {caretaker}<br/>Address: {address}</i>", body_style))
        story.append(Spacer(1, 4))

        # Section 2
        story.append(Paragraph("[ 2. PROBLEM LIST & CLINICAL DIAGNOSES ]", h_style))
        prob_text = "<b>Primary / Acute Discharge Diagnoses:</b><br/>"
        p_items = []
        if p_ccf: p_items.append("• Decompensated Heart Failure")
        if p_apo: p_items.append("• Acute Pulmonary Edema")
        if p_copd: p_items.append("• Acute Exacerbation of COPD / Asthma")
        if p_bronch: p_items.append(f"• Bronchiectasis ({bronch_type}): {bronch_detail}")
        if p_ild: p_items.append(f"• Interstitial Lung Disease ({ild_type}): {ild_detail}")
        if p_sepsis: p_items.append(f"• Severe Sepsis secondary to: {sepsis_source}")
        if p_poisoning: p_items.append(f"• Poisoning: {poisoning_detail}")
        if p_pneu: p_items.append(f"• Severe Pneumonia ({pneu_type}): {pneu_detail}")
        if p_snake: p_items.append(f"• Snake Bite with Envenomation: {snake_detail}")
        if p_acs: p_items.append(f"• ACS ({acs_type}) - TIMI: {acs_timi}")
        if s_acs: p_items.append("• Secondary Acute Coronary Syndrome")
        if p_pe: p_items.append(f"• Pulmonary Embolism ({pe_category}){f' [Resp Mod: {pe_resp_mod}]' if pe_resp_mod != 'None / Not Applicable' else ''}")
        if p_stroke_pri: p_items.append(f"• Acute Stroke ({stroke_type}): {stroke_subtype}{f' (NIHSS: {nihss_score})' if nihss_score else ''}")
        if p_withdrawal: p_items.append(f"• Drug Withdrawal ({withdrawal_type})")
        if p_seizure: p_items.append(f"• Seizures ({seizure_type}){f': {seizure_detail}' if seizure_detail else ''}")
        if other_primary: p_items.append(f"• Others: {other_primary}")
        if not p_items: p_items.append("• Nil acute primary diagnoses selected.")
        prob_text += "<br/>".join(p_items)

        prob_text += "<br/><br/><b>Secondary Problems & Comorbidities:</b><br/>"
        s_items = []
        if s_aki: s_items.append(f"• AKI due to: {aki_cause if aki_cause else 'Diagnosed'}")
        if s_ards: s_items.append(f"• ARDS ({ards_severity if ards_severity else 'Diagnosed'})")
        if s_rv_dys: s_items.append("• Right Ventricular Dysfunction / Failure")
        if s_arrhythmia: s_items.append(f"• Cardiac Arrhythmia: {arrhythmia_detail if arrhythmia_detail else 'Diagnosed'}")
        if s_stroke: s_items.append(f"• Stroke (Secondary){f': {s_stroke_detail}' if s_stroke_detail else ''}")
        if s_pe_sec: s_items.append(f"• Pulmonary Embolism (Secondary){f': {s_pe_detail}' if s_pe_detail else ''}")
        if c_hf:
            hf_str = f"• Heart Failure ({hf_stage})"
            if hf_subtype: hf_str += f" [{hf_subtype}]"
            if hf_detail: hf_str += f": {hf_detail}"
            s_items.append(hf_str)
        if c_ckd_early: s_items.append(f"• CKD: {ckd_stage_sel}{f' ({ckd_baseline})' if ckd_baseline else ''}")
        if c_esrf: s_items.append(f"• Advanced CKD / ESRF: {esrf_cat}{f' ({esrf_detail})' if esrf_detail else ''}")
        if c_cad: s_items.append(f"• CAD / ASCVD: {cad_detail if cad_detail else 'Diagnosed'}")
        if c_dm: s_items.append(f"• Diabetes Mellitus: {dm_detail if dm_detail else 'Diagnosed'}")
        if c_htn: s_items.append("• Hypertension")
        if other_comorb: s_items.append(f"• Other Comorbidities: {other_comorb}")
        if not s_items: s_items.append("• Nil secondary comorbidities selected.")
        prob_text += "<br/>".join(s_items)

        if frailty_selected or nyha_mets != "Not Specified" or func_notes:
            prob_text += "<br/><br/><b>Functional Status & Capacity:</b><br/>"
            if frailty_selected: prob_text += f"• Mobility / Frailty: {', '.join(frailty_selected)}<br/>"
            if nyha_mets != "Not Specified": prob_text += f"• NYHA / METS Capacity: {nyha_mets}<br/>"
            if func_notes: prob_text += f"• Functional Notes: {func_notes}<br/>"

        story.append(Paragraph(prob_text, body_style))
        story.append(Spacer(1, 4))

        # Section 3
        story.append(Paragraph("[ 3. CLINICAL PROGRESS, POCUS & CEILING OF CARE ]", h_style))
        prog_text = (
            f"<b>Main Presentation:</b> {presentation}<br/>"
            f"<b>Initial Acute Interventions:</b> O2: {int_o2} {f'({int_o2_remarks})' if int_o2_remarks else ''} | Fluid: {int_fluid} {f'({int_fluid_remarks})' if int_fluid_remarks else ''} | Inotropes: {int_inotropes} {f'({int_inotropes_acute_remarks})' if int_inotropes_acute_remarks else ''}<br/>"
            f"<b>Initial POCUS (By {ed_pocus_performer}):</b> {ed_scan_findings if ed_scan_findings else 'N/A'}<br/>"
            f"<b>Ward Progress:</b> Highest O2: {max_o2_modality} (FiO2: {max_fio2}, Duration: {o2_duration}). Concentrator Needed: {o2_conc_dis} ({o2_conc_duration}). Ward Inotropes: {inotropes_str}."
        )
        if dp_lines:
            dp_text = "<b>Daily Ward Round Progression & Management Plan:</b><br/>" + "<br/>".join(dp_lines)
            story.append(Paragraph(dp_text, body_style))
        story.append(Paragraph(prog_text, body_style))
        story.append(Spacer(1, 4))

        resus_box_text = (
            "<b><font color='#990000'>RESUSCITATION STATUS & CEILING OF CARE:</font></b><br/>"
            f"• Advanced Directive / Wish: {Advance_directive}<br/>"
            f"• Resuscitation Status: {', '.join(resus_code_selected) if resus_code_selected else 'Full Code'}<br/>"
            f"• Maximum Ceiling Interventions: {ceiling_str}<br/>"
            f"• Directives / Notes: {resus_notes if resus_notes else 'NIL'}"
        )
        t_resus = Table([[Paragraph(resus_box_text, body_style)]], colWidths=[530])
        t_resus.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#FFF2CC')),
            ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#D6B656')),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 6),
            ('RIGHTPADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(t_resus)
        story.append(Spacer(1, 4))



        # Section 4
        story.append(Paragraph("[ 4. KEY DIAGNOSTIC & LABORATORY TRENDS ]", h_style))
        if has_abg:
            story.append(Paragraph("<b>Serial Arterial Blood Gas (ABG) Flowsheet:</b>", body_style))
            col_w = max(30, int(430 / max(1, len(active_abg_indices))))
            abg_table_data = [[
                Paragraph("<b>Parameter</b>", table_hdr)
            ] + [Paragraph(f"<b>{abg_times[i]}</b>", table_hdr) for i in active_abg_indices]]
            
            for label, vals in abg_inputs.items():
                row_cells = [Paragraph(f"<b>{label}</b>", table_text)]
                for i in active_abg_indices:
                    v = vals[i] if i < len(vals) else ""
                    row_cells.append(Paragraph(v, table_text))
                abg_table_data.append(row_cells)
                
            t_abg_pdf = Table(abg_table_data, colWidths=[100] + [col_w] * len(active_abg_indices))
            t_abg_pdf.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1B365D')),
                ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
                ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E5E5')),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('TOPPADDING', (0,0), (-1,-1), 3),
                ('BOTTOMPADDING', (0,0), (-1,-1), 3),
                ('LEFTPADDING', (0,0), (-1,-1), 4),
                ('RIGHTPADDING', (0,0), (-1,-1), 4),
            ]))
            story.append(t_abg_pdf)
            story.append(Spacer(1, 4))

        story.append(Paragraph("<b>Main Laboratory Flowsheet:</b>", body_style))
        lab_table_data = [[
            Paragraph("<b>Parameter</b>", table_hdr),
            Paragraph(f"<b>Adm ({date_adm_str})</b>", table_hdr),
            Paragraph(f"<b>Day 1 ({date_mid1_str})</b>", table_hdr),
            Paragraph(f"<b>Day 2 ({date_mid2_str})</b>", table_hdr),
            Paragraph(f"<b>Day 3 ({date_mid3_str})</b>", table_hdr),
            Paragraph(f"<b>Discharge ({date_dis_str})</b>", table_hdr)
        ]]
        for p_name, (p_n, p_u, v1, v2, v3, v4, v5) in lab_inputs.items():
            if v1 or v2 or v3 or v4 or v5:
                p_lbl = f"<b>{p_n}</b> ({p_u})" if p_u != "Custom" else f"<b>{p_n}</b>"
                lab_table_data.append([
                    Paragraph(p_lbl, table_text),
                    Paragraph(v1, table_text),
                    Paragraph(v2, table_text),
                    Paragraph(v3, table_text),
                    Paragraph(v4, table_text),
                    Paragraph(v5, table_text)
                ])

        t_labs = Table(lab_table_data, colWidths=[130, 80, 80, 80, 80, 80])
        t_labs.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1B365D')),
            ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E5E5')),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('TOPPADDING', (0,0), (-1,-1), 3),
            ('BOTTOMPADDING', (0,0), (-1,-1), 3),
            ('LEFTPADDING', (0,0), (-1,-1), 4),
            ('RIGHTPADDING', (0,0), (-1,-1), 4),
        ]))
        story.append(t_labs)
        story.append(Spacer(1, 4))

        if has_cs and cs_table_entries:
            story.append(Paragraph("<b>Microbiological Culture & Sensitivity (C&S) & Antibiotics Trends:</b>", body_style))
            cs_pdf_data = [[
                Paragraph("<b>Specimen / Test</b>", table_hdr),
                Paragraph("<b>Date</b>", table_hdr),
                Paragraph("<b>Organism / Result</b>", table_hdr),
                Paragraph("<b>Antibiotics Given / Sensitivity</b>", table_hdr)
            ]]
            for spec, dt, org, abx in cs_table_entries:
                cs_pdf_data.append([
                    Paragraph(f"<b>{spec}</b>", table_text),
                    Paragraph(dt, table_text),
                    Paragraph(org, table_text),
                    Paragraph(abx, table_text)
                ])
            t_cs_pdf = Table(cs_pdf_data, colWidths=[120, 50, 170, 170])
            t_cs_pdf.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1B365D')),
                ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
                ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E5E5')),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('TOPPADDING', (0,0), (-1,-1), 3),
                ('BOTTOMPADDING', (0,0), (-1,-1), 3),
                ('LEFTPADDING', (0,0), (-1,-1), 4),
                ('RIGHTPADDING', (0,0), (-1,-1), 4),
            ]))
            story.append(t_cs_pdf)
            story.append(Spacer(1, 4))

        # Section 5
        story.append(Paragraph("[ 5. MANAGEMENT PLAN & DISCHARGE REGIMEN ]", h_style))
        m_pdf_text = f"• <b>Inpatient / Active Meds:</b> {inpatient_regimen_text if inpatient_regimen_text else 'NIL'}<br/><br/>"

        m_pdf_text += "<b>Group A: Active / Continued / Restarted Pre-Admission (Home) Medications:</b><br/>"

        if continued_home_meds:
            for name, stat, reason in continued_home_meds:
                r_str = f" (Reason: {reason})" if reason else ""
                m_pdf_text += f"• {name} — [{stat}]{r_str}<br/>"
        else:
            m_pdf_text += "• Nil pre-admission home medications continued or restarted.<br/>"

        m_pdf_text += "<br/><b>Group B: Newly Initiated Discharge Medications:</b><br/>"
        med_lines = []
        m_count = 1
        if m_panto: med_lines.append(f"{m_count}. Pantoprazole: {val_panto}"); m_count += 1
        if m_caco3: med_lines.append(f"{m_count}. Calcium Carbonate: {val_caco3}"); m_count += 1
        if m_rocal: med_lines.append(f"{m_count}. Rocaltrol: {val_rocal}"); m_count += 1
        if m_sglt2: med_lines.append(f"{m_count}. SGLT2i: {val_sglt2}"); m_count += 1
        if m_spiro: med_lines.append(f"{m_count}. Spironolactone: {val_spiro}"); m_count += 1
        if m_fruse: med_lines.append(f"{m_count}. Frusemide: {val_fruse}"); m_count += 1
        if m_amlo: med_lines.append(f"{m_count}. Amlodipine: {val_amlo}"); m_count += 1
        if m_glyprin: med_lines.append(f"{m_count}. Glyprin / Aspirin: {val_glyprin}"); m_count += 1
        if m_atorva: med_lines.append(f"{m_count}. Atorvastatin: {val_atorva}"); m_count += 1
        if m_biso: med_lines.append(f"{m_count}. Bisoprolol: {val_biso}"); m_count += 1
        if m_perin: med_lines.append(f"{m_count}. Perindopril: {val_perin}"); m_count += 1
        if m_arni: med_lines.append(f"{m_count}. ARNI: {val_arni}"); m_count += 1
        if m_metformin: med_lines.append(f"{m_count}. Metformin: {val_metformin}"); m_count += 1
        if m_gliclazide: med_lines.append(f"{m_count}. Gliclazide: {val_gliclazide}"); m_count += 1
        if m_insulin: med_lines.append(f"{m_count}. Insulin: {val_insulin}"); m_count += 1
        if m_prazosin: med_lines.append(f"{m_count}. Prazosin: {val_prazosin}"); m_count += 1
        if m_zincofer: med_lines.append(f"{m_count}. Zincofer: {val_zincofer}"); m_count += 1
        if m_vit: med_lines.append(f"{m_count}. Vitamins: {val_vit}"); m_count += 1
        if m_morphine: med_lines.append(f"{m_count}. Syp Morphine: {val_morphine}"); m_count += 1
        if m_pcm: med_lines.append(f"{m_count}. Paracetamol: {val_pcm}"); m_count += 1
        if med_custom: med_lines.append(f"Additional Meds: {med_custom}")

        m_pdf_text += "<br/>".join(med_lines)
        if chk_p_reg and pred_regimen_summary:
            m_pdf_text += f"<br/><br/><b>{pred_regimen_summary.replace(chr(10), '<br/>')}</b>"
        if chk_d_reg and dexa_regimen_summary:
            m_pdf_text += f"<br/><br/><b>{dexa_regimen_summary.replace(chr(10), '<br/>')}</b>"
        if chk_ste_custom and ste_custom:
            m_pdf_text += f"<br/><br/><b>• Other Steroid Regime: {ste_custom.replace(chr(10), '<br/>')}</b>"

        m_pdf_text += "<br/><br/><b>Pre-Admission Medications Withheld / Discontinued:</b><br/>"
        if withheld_home_meds:
            for name, stat, reason in withheld_home_meds:
                r_str = f" (Reason: {reason})" if reason else ""
                m_pdf_text += f"• {name} — [{stat}]{r_str}<br/>"
        else:
            m_pdf_text += "• Nil pre-admission home medications withheld or discontinued.<br/>"

        story.append(Paragraph(m_pdf_text, body_style))
        story.append(Spacer(1, 4))

        # Section 6
        story.append(Paragraph("[ 6. TO COME AGAIN (TCA) / FOLLOW-UP PLAN & REFER BACK CRITERIA ]", h_style))
        plan_text = (
            f"• <b>TCA AIM Rapid Review Clinic Plan:</b> {aim_clinic_plan or 'NIL'}<br/>"
            f"• <b>TCA Klinik Kesihatan (KK) Appointment Date:</b> {tca_kk_str}<br/>"
            f"• <b>TCA Other Specialist Clinic Appointment:</b> {tca_subspec_str}{f' ({tca_subspec_name})' if tca_subspec_name else ''}<br/>"
            f"• <b>TCA Imaging / Radiology Appointment:</b> {tca_img_str}{f' ({tca_img_type})' if tca_img_type else ''}<br/>"
            f"• <b>TCA Planned Intervention / Procedure:</b> {tca_intervention_str}{f' ({tca_intervention_type})' if tca_intervention_type else ''}<br/>"
            f"• <b>TCA Special Investigation (Special Ix / Review):</b> {tca_special_ix_str}{f' ({tca_special_ix_type})' if tca_special_ix_type else ''}<br/>"
            f"• <b>Other Subspecialty Clinic Notes:</b> {other_clinic_plan or 'NIL'}<br/>"
            f"• <b>Refer Back / Emergency Return Criteria:</b> {red_flags or 'NIL'}<br/><br/>"
            f"<b>Medical Officer:</b> {mo_name1 or 'NIL'} {f'(VMO: {vmo_name})' if vmo_name else ''} {f'(Incharge: {mo_name2})' if mo_name2 else ''}&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<b>Signature:</b> _______________&nbsp;&nbsp;&nbsp;&nbsp;<b>Date:</b> ________"
        )
        story.append(Paragraph(plan_text, body_style))

        doc.build(story)
        return buffer.getvalue()

    doc_bytes = generate_docx()
    pdf_bytes = generate_pdf()

    col_down1, col_down2 = st.columns(2)
    with col_down1:
        st.download_button(
            label="📄 Download Formatted Word Document (.docx)",
            data=doc_bytes,
            file_name=f"AIM_Discharge_{rn_mrn if rn_mrn else 'Draft'}.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            **_w_kw(True)
        )
        st.caption("📱 **Mobile Tip**: **Press & Hold (Long Press)** and choose **'Download Linked File'** to keep the app screen open.")

    with col_down2:
        if globals().get("HAS_REPORTLAB", False) and pdf_bytes:
            st.download_button(
                label="📑 Download Formatted PDF Document (.pdf)",
                data=pdf_bytes,
                file_name=f"AIM_Discharge_{rn_mrn if rn_mrn else 'Draft'}.pdf",
                mime="application/pdf",
                **_w_kw(True)
            )
        else:
            st.info("💡 **PDF Export Note**: Word (.docx) export is ready! To enable PDF downloads, add `reportlab` to your `requirements.txt` file in GitHub.")

    # SECTION B: CLINICAL REFERRAL LETTER EXPORTER
    st.markdown("---")
    st.subheader("✉️ Section B: Clinical Referral Letter Exporter")
    st.caption("⚡ Generate a formal consultation/referral letter formatted identically to the full discharge summary for outpatient clinics, KKs, or inter-hospital transfers.")

    col_ref1, col_ref2 = st.columns(2)
    with col_ref1:
        ref_target_facility = st.text_input("Target Referral Facility / Clinic", value="", key="txt_ref_facility")
        ref_target_dept = st.text_input("Receiving Department / Specialist", value="", key="txt_ref_dept")
    with col_ref2:
        ref_urgency = st.selectbox("Urgency Level", ["Routine (Within 2–4 weeks)", "Semi-Urgent (Within 1 week)", "Urgent / Immediate Transfer"], key="sel_ref_urgency")
        ref_reason = st.text_area("Primary Reason for Referral & Clinical Question", value="", key="txt_ref_reason")

    referral_text = (
        "================================================================================\n"
        " CLINICAL CONSULTATION / REFERRAL LETTER\n"
        "================================================================================\n\n"
        f"Target Facility / Clinic: {ref_target_facility}\n"
        f"Receiving Specialist: {ref_target_dept}\n"
        f"Urgency Level: {ref_urgency}    Date of Referral: {dis_date}\n\n"
        f"Primary Reason for Referral & Clinical Question:\n{ref_reason}\n\n"
        + summary_text
    )

    st.session_state["txt_referral_preview"] = referral_text
    st.text_area("Plain Text Referral Letter (Copyable for EHR)", value=referral_text, height=300, key="txt_referral_preview")

    def generate_referral_docx():
        globals().update(_get_export_context(st.session_state))
        rdoc = docx.Document()
        
        if logo_file is not None:
            try:
                logo_file.seek(0)
                rp_logo = rdoc.add_paragraph()
                rp_logo.alignment = WD_ALIGN_PARAGRAPH.CENTER
                rrun_logo = rp_logo.add_run()
                rrun_logo.add_picture(io.BytesIO(logo_file.read()), width=Inches(1.5))
            except Exception:
                pass

        rsec = rdoc.sections[0]
        rsec.top_margin = Inches(0.8)
        rsec.bottom_margin = Inches(0.8)
        rsec.left_margin = Inches(0.8)
        rsec.right_margin = Inches(0.8)

        rtitle = rdoc.add_paragraph()
        rrun = rtitle.add_run("CLINICAL CONSULTATION / REFERRAL LETTER")
        rrun.bold = True
        rrun.font.size = Pt(14)
        rrun.font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)
        rtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER

        def add_rsec_heading(title):
            p = rdoc.add_paragraph()
            p.paragraph_format.space_before = Pt(10)
            p.paragraph_format.space_after = Pt(4)
            run = p.add_run(title)
            run.bold = True
            run.font.size = Pt(11)
            run.font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

        add_rsec_heading("[ RECIPIENT & REFERRAL HEADER ]")
        t_ref = rdoc.add_table(rows=2, cols=2)
        t_ref.style = 'Table Grid'
        t_ref.alignment = WD_TABLE_ALIGNMENT.CENTER
        t_ref.rows[0].cells[0].text = f"Target Facility / Clinic: {ref_target_facility}"
        t_ref.rows[0].cells[1].text = f"Receiving Specialist: {ref_target_dept}"
        t_ref.rows[1].cells[0].text = f"Urgency Level: {ref_urgency}"
        t_ref.rows[1].cells[1].text = f"Date of Referral: {dis_date}"

        p_reason = rdoc.add_paragraph()
        p_reason.paragraph_format.space_before = Pt(6)
        p_reason.add_run("Primary Reason for Referral & Clinical Question:\n").bold = True
        p_reason.add_run(f"{ref_reason}\n")

        add_rsec_heading("[ 1. PATIENT DEMOGRAPHICS & WARD METADATA ]")
        t1 = rdoc.add_table(rows=5, cols=2)
        t1.style = 'Table Grid'
        t1.alignment = WD_TABLE_ALIGNMENT.CENTER
        for idx, (c1, c2) in enumerate(row_data):
            t1.rows[idx].cells[0].text = c1
            t1.rows[idx].cells[1].text = c2

        p_meta = rdoc.add_paragraph()
        p_meta.add_run(f"Contact No: {contact_num} | Caretaker: {caretaker}\nAddress: {address}").italic = True

        add_rsec_heading("[ 2. PROBLEM LIST & CLINICAL DIAGNOSES ]")
        p_prob = rdoc.add_paragraph()
        p_prob.add_run("Primary / Acute Discharge Diagnoses:\n").bold = True
        if p_ccf: p_prob.add_run("• Decompensated Heart Failure\n")
        if p_apo: p_prob.add_run("• Acute Pulmonary Edema\n")
        if p_copd: p_prob.add_run("• Acute Exacerbation of COPD / Asthma\n")
        if p_bronch: p_prob.add_run(f"• Bronchiectasis ({bronch_type}): {bronch_detail}\n")
        if p_ild: p_prob.add_run(f"• Interstitial Lung Disease ({ild_type}): {ild_detail}\n")
        if p_sepsis: p_prob.add_run(f"• Severe Sepsis secondary to: {sepsis_source}\n")
        if p_poisoning: p_prob.add_run(f"• Poisoning: {poisoning_detail}\n")
        if p_pneu: p_prob.add_run(f"• Severe Pneumonia ({pneu_type}): {pneu_detail}\n")
        if p_snake: p_prob.add_run(f"• Snake Bite with Envenomation: {snake_detail}\n")
        if p_acs: p_prob.add_run(f"• Acute Coronary Syndrome ({acs_type}) - TIMI: {acs_timi}\n")
        if s_acs: p_prob.add_run("• Secondary Acute Coronary Syndrome\n")
        if p_pe: p_prob.add_run(f"• Pulmonary Embolism ({pe_category}){f' [Resp Mod: {pe_resp_mod}]' if pe_resp_mod != 'None / Not Applicable' else ''}\n")
        if p_stroke_pri:
            p_prob.add_run(f"• Acute Stroke ({stroke_type}): {stroke_subtype}\n")
            if nihss_score: p_prob.add_run(f"  - NIHSS Score: {nihss_score}\n")
        if p_withdrawal: p_prob.add_run(f"• Drug Withdrawal ({withdrawal_type})\n")
        if p_seizure: p_prob.add_run(f"• Seizures ({seizure_type}){f': {seizure_detail}' if seizure_detail else ''}\n")
        if other_primary: p_prob.add_run(f"• Others: {other_primary}\n")

        p_prob.add_run("\nSecondary Problems & Comorbidities:\n").bold = True
        if s_aki: p_prob.add_run(f"• AKI due to: {aki_cause if aki_cause else 'Diagnosed'}\n")
        if s_ards: p_prob.add_run(f"• ARDS ({ards_severity if ards_severity else 'Diagnosed'})\n")
        if s_rv_dys: p_prob.add_run("• Right Ventricular Dysfunction / Failure\n")
        if s_arrhythmia: p_prob.add_run(f"• Cardiac Arrhythmia: {arrhythmia_detail if arrhythmia_detail else 'Diagnosed'}\n")
        if s_stroke: p_prob.add_run(f"• Stroke (Secondary){f': {s_stroke_detail}' if s_stroke_detail else ''}\n")
        if s_pe_sec: p_prob.add_run(f"• Pulmonary Embolism (Secondary){f': {s_pe_detail}' if s_pe_detail else ''}\n")
        if c_hf:
            hf_str = f"• Heart Failure: {hf_stage}"
            if hf_subtype: hf_str += f" [{hf_subtype}]"
            if hf_detail: hf_str += f": {hf_detail}"
            p_prob.add_run(f"{hf_str}\n")
        if c_ckd_early: p_prob.add_run(f"• CKD: {ckd_stage_sel}{f' ({ckd_baseline})' if ckd_baseline else ''}\n")
        if c_esrf: p_prob.add_run(f"• Advanced CKD / ESRF: {esrf_cat}{f' ({esrf_detail})' if esrf_detail else ''}\n")
        if c_cad: p_prob.add_run(f"• CAD / ASCVD: {cad_detail if cad_detail else 'Diagnosed'}\n")
        if c_dm: p_prob.add_run(f"• Diabetes Mellitus: {dm_detail if dm_detail else 'Diagnosed'}\n")
        if c_htn: p_prob.add_run("• Hypertension\n")
        if other_comorb: p_prob.add_run(f"• Other Comorbidities: {other_comorb}\n")

        if frailty_selected or nyha_mets != "Not Specified" or func_notes:
            p_prob.add_run("\nFunctional Status & Capacity:\n").bold = True
            if frailty_selected: p_prob.add_run(f"• Mobility / Frailty: {', '.join(frailty_selected)}\n")
            if nyha_mets != "Not Specified": p_prob.add_run(f"• NYHA / METS Capacity: {nyha_mets}\n")
            if func_notes: p_prob.add_run(f"• Functional Notes: {func_notes}\n")

        add_rsec_heading("[ 3. CLINICAL PROGRESS, POCUS & CEILING OF CARE ]")
        p_prog = rdoc.add_paragraph()
        p_prog.add_run(f"Main Presentation: {presentation}\n")
        p_prog.add_run("Initial Acute Interventions:\n").bold = True
        p_prog.add_run(f"• Oxygen: {int_o2} {f'({int_o2_remarks})' if int_o2_remarks else ''}\n")
        p_prog.add_run(f"• Fluid Bolus: {int_fluid} {f'({int_fluid_remarks})' if int_fluid_remarks else ''}\n")
        p_prog.add_run(f"• Inotropes: {int_inotropes} {f'({int_inotropes_acute_remarks})' if int_inotropes_acute_remarks else ''}\n")
        p_prog.add_run(f"• Initial POCUS (By {ed_pocus_performer}): {ed_scan_findings if ed_scan_findings else 'N/A'}\n\n")

        p_prog.add_run("Ward Clinical Progress:\n").bold = True
        p_prog.add_run(f"• Highest Oxygen Modality: {max_o2_modality if max_o2_modality else 'Room Air'} (FiO2: {max_fio2 if max_fio2 else '21'}, Duration: {o2_duration if o2_duration else ''})\n")
        p_prog.add_run(f"• Oxygen Concentrator Needed: {o2_conc_dis if o2_conc_dis else 'No'} ({o2_conc_duration if o2_conc_duration else ''})\n")
        p_prog.add_run(f"• Ward Inotropes: {inotropes_str if inotropes_str else 'Nil in ward'}\n\n")
        if dp_lines:
            p_prog.add_run("Daily Ward Round Progression & Management Plan:\n").bold = True
            for dpline in dp_lines:
                p_prog.add_run(f"{dpline}\n")
            p_prog.add_run("\n")

        if inmed_list:
            p_prog.add_run("Inpatient Medications & Treatment Administered:\n").bold = True
            for imline in inmed_list:
                p_prog.add_run(f"{imline}\n")
            p_prog.add_run("\n")

        p_prog.add_run("Ward POCUS & Diagnostics:\n").bold = True
        p_prog.add_run(f"• Cardiac: {pocus_heart} | Lung: {pocus_lung}\n")
        p_prog.add_run(f"• PLR: {pocus_plr} | Vessels: {pocus_vessels} | Others: {pocus_others}\n")
        p_prog.add_run(f"• Clinical Interpretation: {pocus_interp}\n")
        p_prog.add_run(f"• Diagnostics: ECG: {ecg_findings} | CXR: {cxr_findings} | Other Imagings: {other_ix}\n")
        p_prog.add_run(dial_info)

        if proc_summary_lines:
            p_prog.add_run("Inpatient Procedures Performed:\n").bold = True
            for pline in proc_summary_lines:
                p_prog.add_run(f"{pline}\n")

        t_resus = rdoc.add_table(rows=1, cols=1)
        t_resus.style = 'Table Grid'
        rcell = t_resus.rows[0].cells[0]
        shd = parse_xml(r'<w:shd {} w:fill="FFF2CC"/>'.format(nsdecls('w')))
        rcell._tc.get_or_add_tcPr().append(shd)
        p_r = rcell.paragraphs[0]
        run_r_head = p_r.add_run("RESUSCITATION STATUS & CEILING OF CARE:\n")
        run_r_head.bold = True
        run_r_head.font.color.rgb = RGBColor(0x99, 0x00, 0x00)
        p_r.add_run(f"• Advanced Directive / Wish: {Advance_directive}\n")
        p_r.add_run(f"• Resuscitation Status: {', '.join(resus_code_selected) if resus_code_selected else 'Full Code'}\n")
        p_r.add_run(f"• Maximum Ceiling Interventions: {ceiling_str}\n")
        p_r.add_run(f"• Directives / Notes: {resus_notes if resus_notes else 'NIL'}")



        add_rsec_heading("[ 4. KEY DIAGNOSTIC & LABORATORY TRENDS ]")
        if has_abg:
            p_abg_hdr = rdoc.add_paragraph()
            p_abg_hdr.add_run("Serial Arterial Blood Gas (ABG) Flowsheet:").bold = True
            t_abg = rdoc.add_table(rows=len(abg_inputs)+1, cols=len(active_abg_indices)+1)
            t_abg.style = 'Table Grid'
            abg_headers = ["Parameter"] + [abg_times[i] for i in active_abg_indices]
            for idx, h in enumerate(abg_headers):
                t_abg.rows[0].cells[idx].text = h
                t_abg.rows[0].cells[idx].paragraphs[0].runs[0].bold = True
            
            for r_idx, (label, vals) in enumerate(abg_inputs.items(), start=1):
                t_abg.rows[r_idx].cells[0].text = label
                for c_idx, i in enumerate(active_abg_indices):
                    t_abg.rows[r_idx].cells[c_idx+1].text = vals[i] if i < len(vals) else ""
            
            rdoc.add_paragraph()

        p_lab_hdr = rdoc.add_paragraph()
        p_lab_hdr.add_run("Main Laboratory Flowsheet:").bold = True
        
        t_labs = rdoc.add_table(rows=num_rows, cols=6)
        t_labs.style = 'Table Grid'
        for idx, h in enumerate(headers):
            t_labs.rows[0].cells[idx].text = h
            t_labs.rows[0].cells[idx].paragraphs[0].runs[0].bold = True

        for r_idx, (p_n, p_u, v1, v2, v3, v4, v5) in enumerate(active_labs, start=1):
            lbl = f"{p_n} ({p_u})" if p_u != "Custom" else p_n
            t_labs.rows[r_idx].cells[0].text = lbl
            t_labs.rows[r_idx].cells[1].text = v1
            t_labs.rows[r_idx].cells[2].text = v2
            t_labs.rows[r_idx].cells[3].text = v3
            t_labs.rows[r_idx].cells[4].text = v4
            t_labs.rows[r_idx].cells[5].text = v5

        add_rsec_heading("[ 5. DISCHARGE MEDICATIONS & MEDICATION RECONCILIATION ]")
        p_meds = rdoc.add_paragraph()
        
        p_meds.add_run("Master Pre-Admission / Home Medication Reconciliation List:\n").bold = True
        if home_meds_list:
            for hline in home_meds_list:
                p_meds.add_run(f"{hline}\n")
        else:
            p_meds.add_run("• Nil pre-admission home medications recorded.\n")

        p_meds.add_run("\nGroup A: Active / Continued / Restarted Pre-Admission (Home) Medications:\n").bold = True
        if continued_home_meds:
            for name, stat, reason in continued_home_meds:
                r_str = f" (Reason/Notes: {reason})" if reason else ""
                p_meds.add_run(f"• {name} — [{stat}]{r_str}\n")
        else:
            p_meds.add_run("• Nil pre-admission home medications continued or restarted.\n")

        p_meds.add_run("\nGroup B: Newly Initiated Discharge Medications:\n").bold = True
        m_count = 1
        if m_panto: p_meds.add_run(f"{m_count}. Pantoprazole: {val_panto}\n"); m_count += 1
        if m_caco3: p_meds.add_run(f"{m_count}. Calcium Carbonate: {val_caco3}\n"); m_count += 1
        if m_rocal: p_meds.add_run(f"{m_count}. Rocaltrol: {val_rocal}\n"); m_count += 1
        if m_sglt2: p_meds.add_run(f"{m_count}. SGLT2i: {val_sglt2}\n"); m_count += 1
        if m_spiro: p_meds.add_run(f"{m_count}. Spironolactone: {val_spiro}\n"); m_count += 1
        if m_fruse: p_meds.add_run(f"{m_count}. Frusemide: {val_fruse}\n"); m_count += 1
        if m_amlo: p_meds.add_run(f"{m_count}. Amlodipine: {val_amlo}\n"); m_count += 1
        if m_glyprin: p_meds.add_run(f"{m_count}. Glyprin / Aspirin: {val_glyprin}\n"); m_count += 1
        if m_atorva: p_meds.add_run(f"{m_count}. Atorvastatin: {val_atorva}\n"); m_count += 1
        if m_biso: p_meds.add_run(f"{m_count}. Bisoprolol: {val_biso}\n"); m_count += 1
        if m_perin: p_meds.add_run(f"{m_count}. Perindopril: {val_perin}\n"); m_count += 1
        if m_arni: p_meds.add_run(f"{m_count}. ARNI: {val_arni}\n"); m_count += 1
        if m_metformin: p_meds.add_run(f"{m_count}. Metformin: {val_metformin}\n"); m_count += 1
        if m_gliclazide: p_meds.add_run(f"{m_count}. Gliclazide: {val_gliclazide}\n"); m_count += 1
        if m_insulin: p_meds.add_run(f"{m_count}. Insulin: {val_insulin}\n"); m_count += 1
        if m_prazosin: p_meds.add_run(f"{m_count}. Prazosin: {val_prazosin}\n"); m_count += 1
        if m_zincofer: p_meds.add_run(f"{m_count}. Zincofer: {val_zincofer}\n"); m_count += 1
        if m_vit: p_meds.add_run(f"{m_count}. Vitamins: {val_vit}\n"); m_count += 1
        if m_morphine: p_meds.add_run(f"{m_count}. Syp Morphine: {val_morphine}\n"); m_count += 1
        if m_pcm: p_meds.add_run(f"{m_count}. Paracetamol: {val_pcm}\n"); m_count += 1
        if med_custom: p_meds.add_run(f"• Additional Discharge Meds: {med_custom}\n")

        if chk_p_reg and pred_regimen_summary:
            p_meds.add_run(f"\n{pred_regimen_summary}\n").bold = True
        if chk_d_reg and dexa_regimen_summary:
            p_meds.add_run(f"\n{dexa_regimen_summary}\n").bold = True
        if chk_ste_custom and ste_custom:
            p_meds.add_run(f"\n• Other Steroid Regime: {ste_custom}\n").bold = True

        p_meds.add_run("\nPre-Admission Medications Withheld / Discontinued:\n").bold = True
        if withheld_home_meds:
            for name, stat, reason in withheld_home_meds:
                r_str = f" (Reason: {reason})" if reason else ""
                p_meds.add_run(f"• {name} — [{stat}]{r_str}\n")
        else:
            p_meds.add_run("• Nil pre-admission home medications withheld or discontinued.\n")

        add_rsec_heading("[ 6. FOLLOW-UP PLAN & REFER BACK CRITERIA ]")
        p_plan = rdoc.add_paragraph()
        p_plan.add_run(f"• TCA AIM Rapid Review Clinic Plan: {aim_clinic_plan}\n")
        p_plan.add_run(f"• TCA Other Specialist Clinic Appointments: {other_clinic_plan}\n")
        p_plan.add_run(f"• Refer Back / Emergency Return Criteria: {red_flags}\n\n")
        p_plan.add_run(f"Medical Officer: {mo_name1} {f'(VMO: {vmo_name})' if vmo_name else ''} {f'(Incharge: {mo_name2})' if mo_name2 else ''}    Signature: _______________ Date: ________")

        target = io.BytesIO()
        rdoc.save(target)
        return target.getvalue()

    def generate_referral_pdf():
        globals().update(_get_export_context(st.session_state))
        if not globals().get("HAS_REPORTLAB", False):
            return None
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=30, rightMargin=30, topMargin=30, bottomMargin=30)
        styles = getSampleStyleSheet()

        rtitle_style = ParagraphStyle('RTitle', parent=styles['Heading1'], fontName='Helvetica-Bold', fontSize=12, textColor=colors.HexColor('#1B365D'), alignment=1, spaceAfter=6)
        rh_style = ParagraphStyle('RHead', parent=styles['Heading2'], fontName='Helvetica-Bold', fontSize=9.5, textColor=colors.HexColor('#1B365D'), spaceBefore=6, spaceAfter=3)
        body_style = ParagraphStyle('RBody', parent=styles['Normal'], fontName='Helvetica', fontSize=8, leading=10.5, spaceAfter=2)
        table_text = ParagraphStyle('RTableText', parent=styles['Normal'], fontName='Helvetica', fontSize=7.5, leading=9.5)
        table_hdr = ParagraphStyle('RTableHdr', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=7.5, leading=9.5, textColor=colors.white)

        rstory = []
        
        # Embed Hospital Logo if uploaded
        if logo_file is not None:
            try:
                logo_file.seek(0)
                # Logo handled if needed
            except Exception:
                pass

        rstory.append(Paragraph("CLINICAL CONSULTATION / REFERRAL LETTER", rtitle_style))
        rstory.append(Spacer(1, 4))

        rstory.append(Paragraph("[ RECIPIENT & REFERRAL HEADER ]", rh_style))
        r_recip_rows = [
            [Paragraph(f"<b>Target Facility / Clinic:</b> {ref_target_facility}", table_text), Paragraph(f"<b>Receiving Specialist:</b> {ref_target_dept}", table_text)],
            [Paragraph(f"<b>Urgency Level:</b> {ref_urgency}", table_text), Paragraph(f"<b>Date of Referral:</b> {dis_date}", table_text)]
        ]
        t_recip = Table(r_recip_rows, colWidths=[265, 265])
        t_recip.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#F8F9FA')),
            ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E5E5')),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('TOPPADDING', (0,0), (-1,-1), 3),
            ('BOTTOMPADDING', (0,0), (-1,-1), 3),
            ('LEFTPADDING', (0,0), (-1,-1), 5),
            ('RIGHTPADDING', (0,0), (-1,-1), 5),
        ]))
        rstory.append(t_recip)
        rstory.append(Paragraph(f"<b>Primary Reason for Referral & Clinical Question:</b><br/>{ref_reason}", body_style))
        rstory.append(Spacer(1, 4))

        rstory.append(Paragraph("[ 1. PATIENT DEMOGRAPHICS & WARD METADATA ]", rh_style))
        demo_rows = [
            [Paragraph(f"<b>Patient Name:</b> {patient_name}", table_text), Paragraph(f"<b>RN / MRN:</b> {rn_mrn}", table_text)],
            [Paragraph(f"<b>IC / Passport:</b> {ic_passport}", table_text), Paragraph(f"<b>Age / Sex:</b> {age_sex}", table_text)],
            [Paragraph(f"<b>Admission Date:</b> {adm_date}", table_text), Paragraph(f"<b>Discharge Date:</b> {dis_date}", table_text)],
            [Paragraph(f"<b>Referral Source:</b> {referral_place} {f'({referral_other})' if referral_other else ''}", table_text), Paragraph(f"<b>Ward / Bed:</b> {ward_bed}", table_text)],
            [Paragraph(f"<b>Attending Dr:</b> {attending_dr}", table_text), Paragraph(f"<b>Subspecialty Team:</b> {subspec_team}", table_text)]
        ]
        rt_demo = Table(demo_rows, colWidths=[265, 265])
        rt_demo.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#F8F9FA')),
            ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E5E5')),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('TOPPADDING', (0,0), (-1,-1), 3),
            ('BOTTOMPADDING', (0,0), (-1,-1), 3),
            ('LEFTPADDING', (0,0), (-1,-1), 5),
            ('RIGHTPADDING', (0,0), (-1,-1), 5),
        ]))
        rstory.append(rt_demo)
        rstory.append(Paragraph(f"<i>Contact No: {contact_num} | Caretaker: {caretaker}<br/>Address: {address}</i>", body_style))
        rstory.append(Spacer(1, 4))

        rstory.append(Paragraph("[ 2. PROBLEM LIST & CLINICAL DIAGNOSES ]", rh_style))
        rprob_text = "<b>Primary / Acute Discharge Diagnoses:</b><br/>"
        p_items = []
        if p_ccf: p_items.append("• Decompensated Heart Failure")
        if p_apo: p_items.append("• Acute Pulmonary Edema")
        if p_copd: p_items.append("• Acute Exacerbation of COPD / Asthma")
        if p_bronch: p_items.append(f"• Bronchiectasis ({bronch_type}): {bronch_detail}")
        if p_ild: p_items.append(f"• Interstitial Lung Disease ({ild_type}): {ild_detail}")
        if p_sepsis: p_items.append(f"• Severe Sepsis secondary to: {sepsis_source}")
        if p_poisoning: p_items.append(f"• Poisoning: {poisoning_detail}")
        if p_pneu: p_items.append(f"• Severe Pneumonia ({pneu_type}): {pneu_detail}")
        if p_snake: p_items.append(f"• Snake Bite with Envenomation: {snake_detail}")
        if p_acs: p_items.append(f"• ACS ({acs_type}) - TIMI: {acs_timi}")
        if s_acs: p_items.append("• Secondary Acute Coronary Syndrome")
        if p_pe: p_items.append(f"• Pulmonary Embolism ({pe_category}){f' [Resp Mod: {pe_resp_mod}]' if pe_resp_mod != 'None / Not Applicable' else ''}")
        if p_stroke_pri: p_items.append(f"• Acute Stroke ({stroke_type}): {stroke_subtype}{f' (NIHSS: {nihss_score})' if nihss_score else ''}")
        if p_withdrawal: p_items.append(f"• Drug Withdrawal ({withdrawal_type})")
        if p_seizure: p_items.append(f"• Seizures ({seizure_type}){f': {seizure_detail}' if seizure_detail else ''}")
        if other_primary: p_items.append(f"• Others: {other_primary}")
        if not p_items: p_items.append("• Nil acute primary diagnoses selected.")
        rprob_text += "<br/>".join(p_items)

        rprob_text += "<br/><br/><b>Secondary Problems & Comorbidities:</b><br/>"
        s_items = []
        if s_aki: s_items.append(f"• AKI due to: {aki_cause if aki_cause else 'Diagnosed'}")
        if s_ards: s_items.append(f"• ARDS ({ards_severity if ards_severity else 'Diagnosed'})")
        if s_rv_dys: s_items.append("• Right Ventricular Dysfunction / Failure")
        if s_arrhythmia: s_items.append(f"• Cardiac Arrhythmia: {arrhythmia_detail if arrhythmia_detail else 'Diagnosed'}")
        if s_stroke: s_items.append(f"• Stroke (Secondary){f': {s_stroke_detail}' if s_stroke_detail else ''}")
        if s_pe_sec: s_items.append(f"• Pulmonary Embolism (Secondary){f': {s_pe_detail}' if s_pe_detail else ''}")
        if c_hf:
            hf_str = f"• Heart Failure ({hf_stage})"
            if hf_subtype: hf_str += f" [{hf_subtype}]"
            if hf_detail: hf_str += f": {hf_detail}"
            s_items.append(hf_str)
        if c_ckd_early: s_items.append(f"• CKD: {ckd_stage_sel}{f' ({ckd_baseline})' if ckd_baseline else ''}")
        if c_esrf: s_items.append(f"• Advanced CKD / ESRF: {esrf_cat}{f' ({esrf_detail})' if esrf_detail else ''}")
        if c_cad: s_items.append(f"• CAD / ASCVD: {cad_detail if cad_detail else 'Diagnosed'}")
        if c_dm: s_items.append(f"• Diabetes Mellitus: {dm_detail if dm_detail else 'Diagnosed'}")
        if c_htn: s_items.append("• Hypertension")
        if other_comorb: s_items.append(f"• Other Comorbidities: {other_comorb}")
        if not s_items: s_items.append("• Nil secondary comorbidities selected.")
        rprob_text += "<br/>".join(s_items)

        if frailty_selected or nyha_mets != "Not Specified" or func_notes:
            rprob_text += "<br/><br/><b>Functional Status & Capacity:</b><br/>"
            if frailty_selected: rprob_text += f"• Mobility / Frailty: {', '.join(frailty_selected)}<br/>"
            if nyha_mets != "Not Specified": rprob_text += f"• NYHA / METS Capacity: {nyha_mets}<br/>"
            if func_notes: rprob_text += f"• Functional Notes: {func_notes}<br/>"

        rstory.append(Paragraph(rprob_text, body_style))
        rstory.append(Spacer(1, 4))

        rstory.append(Paragraph("[ 3. CLINICAL PROGRESS, POCUS & CEILING OF CARE ]", rh_style))
        rprog_text = (
            f"<b>Main Presentation:</b> {presentation}<br/>"
            f"<b>Initial Acute Interventions:</b> O2: {int_o2} {f'({int_o2_remarks})' if int_o2_remarks else ''} | Fluid: {int_fluid} {f'({int_fluid_remarks})' if int_fluid_remarks else ''} | Inotropes: {int_inotropes} {f'({int_inotropes_acute_remarks})' if int_inotropes_acute_remarks else ''}<br/>"
            f"<b>Initial POCUS (By {ed_pocus_performer}):</b> {ed_scan_findings if ed_scan_findings else 'N/A'}<br/>"
            f"<b>Ward Progress:</b> Highest O2: {max_o2_modality} (FiO2: {max_fio2}, Duration: {o2_duration}). Concentrator Needed: {o2_conc_dis} ({o2_conc_duration}). Ward Inotropes: {inotropes_str}."
        )
        if dp_lines:
            rdp_text = "<b>Daily Ward Round Progression & Management Plan:</b><br/>" + "<br/>".join(dp_lines)
            rstory.append(Paragraph(rdp_text, body_style))
        rstory.append(Paragraph(rprog_text, body_style))
        rstory.append(Spacer(1, 4))

        resus_box_text = (
            "<b><font color='#990000'>RESUSCITATION STATUS & CEILING OF CARE:</font></b><br/>"
            f"• Advanced Directive / Wish: {Advance_directive}<br/>"
            f"• Resuscitation Status: {', '.join(resus_code_selected) if resus_code_selected else 'Full Code'}<br/>"
            f"• Maximum Ceiling Interventions: {ceiling_str}<br/>"
            f"• Directives / Notes: {resus_notes if resus_notes else 'NIL'}"
        )
        rt_resus = Table([[Paragraph(resus_box_text, body_style)]], colWidths=[530])
        rt_resus.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#FFF2CC')),
            ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#D6B656')),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 6),
            ('RIGHTPADDING', (0,0), (-1,-1), 6),
        ]))
        rstory.append(rt_resus)
        rstory.append(Spacer(1, 4))



        rstory.append(Paragraph("[ 4. KEY DIAGNOSTIC & LABORATORY TRENDS ]", rh_style))
        if has_abg:
            rstory.append(Paragraph("<b>Serial Arterial Blood Gas (ABG) Flowsheet:</b>", body_style))
            col_w = max(30, int(430 / max(1, len(active_abg_indices))))
            abg_table_data = [[
                Paragraph("<b>Parameter</b>", table_hdr)
            ] + [Paragraph(f"<b>{abg_times[i]}</b>", table_hdr) for i in active_abg_indices]]
            
            for label, vals in abg_inputs.items():
                row_cells = [Paragraph(f"<b>{label}</b>", table_text)]
                for i in active_abg_indices:
                    v = vals[i] if i < len(vals) else ""
                    row_cells.append(Paragraph(v, table_text))
                abg_table_data.append(row_cells)
                
            rt_abg_pdf = Table(abg_table_data, colWidths=[100] + [col_w] * len(active_abg_indices))
            rt_abg_pdf.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1B365D')),
                ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
                ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E5E5')),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('TOPPADDING', (0,0), (-1,-1), 3),
                ('BOTTOMPADDING', (0,0), (-1,-1), 3),
                ('LEFTPADDING', (0,0), (-1,-1), 4),
                ('RIGHTPADDING', (0,0), (-1,-1), 4),
            ]))
            rstory.append(rt_abg_pdf)
            rstory.append(Spacer(1, 4))

        rstory.append(Paragraph("<b>Main Laboratory Flowsheet:</b>", body_style))
        lab_table_data = [[
            Paragraph("<b>Parameter</b>", table_hdr),
            Paragraph(f"<b>Adm ({date_adm_str})</b>", table_hdr),
            Paragraph(f"<b>Day 1 ({date_mid1_str})</b>", table_hdr),
            Paragraph(f"<b>Day 2 ({date_mid2_str})</b>", table_hdr),
            Paragraph(f"<b>Day 3 ({date_mid3_str})</b>", table_hdr),
            Paragraph(f"<b>Discharge ({date_dis_str})</b>", table_hdr)
        ]]
        for p_name, (p_n, p_u, v1, v2, v3, v4, v5) in lab_inputs.items():
            if v1 or v2 or v3 or v4 or v5:
                p_lbl = f"<b>{p_n}</b> ({p_u})" if p_u != "Custom" else f"<b>{p_n}</b>"
                lab_table_data.append([
                    Paragraph(p_lbl, table_text),
                    Paragraph(v1, table_text),
                    Paragraph(v2, table_text),
                    Paragraph(v3, table_text),
                    Paragraph(v4, table_text),
                    Paragraph(v5, table_text)
                ])

        rt_labs = Table(lab_table_data, colWidths=[130, 80, 80, 80, 80, 80])
        rt_labs.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1B365D')),
            ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E5E5')),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('TOPPADDING', (0,0), (-1,-1), 3),
            ('BOTTOMPADDING', (0,0), (-1,-1), 3),
            ('LEFTPADDING', (0,0), (-1,-1), 4),
            ('RIGHTPADDING', (0,0), (-1,-1), 4),
        ]))
        rstory.append(rt_labs)
        rstory.append(Spacer(1, 4))

        rstory.append(Paragraph("[ 5. DISCHARGE MEDICATIONS & MEDICATION RECONCILIATION ]", rh_style))
        
        rm_pdf_text = "<b>Master Pre-Admission / Home Medication Reconciliation List:</b><br/>"
        if home_meds_list:
            for hline in home_meds_list:
                rm_pdf_text += f"{hline}<br/>"
        else:
            rm_pdf_text += "• Nil pre-admission home medications recorded.<br/>"

        rm_pdf_text += "<br/><b>Group A: Active / Continued / Restarted Pre-Admission (Home) Medications:</b><br/>"
        if continued_home_meds:
            for name, stat, reason in continued_home_meds:
                r_str = f" (Reason: {reason})" if reason else ""
                rm_pdf_text += f"• {name} — [{stat}]{r_str}<br/>"
        else:
            rm_pdf_text += "• Nil pre-admission home medications continued or restarted.<br/>"

        rm_pdf_text += "<br/><b>Group B: Newly Initiated Discharge Medications:</b><br/>"
        med_lines = []
        m_count = 1
        if m_panto: med_lines.append(f"{m_count}. Pantoprazole: {val_panto}"); m_count += 1
        if m_caco3: med_lines.append(f"{m_count}. Calcium Carbonate: {val_caco3}"); m_count += 1
        if m_rocal: med_lines.append(f"{m_count}. Rocaltrol: {val_rocal}"); m_count += 1
        if m_sglt2: med_lines.append(f"{m_count}. SGLT2i: {val_sglt2}"); m_count += 1
        if m_spiro: med_lines.append(f"{m_count}. Spironolactone: {val_spiro}"); m_count += 1
        if m_fruse: med_lines.append(f"{m_count}. Frusemide: {val_fruse}"); m_count += 1
        if m_amlo: med_lines.append(f"{m_count}. Amlodipine: {val_amlo}"); m_count += 1
        if m_glyprin: med_lines.append(f"{m_count}. Glyprin / Aspirin: {val_glyprin}"); m_count += 1
        if m_atorva: med_lines.append(f"{m_count}. Atorvastatin: {val_atorva}"); m_count += 1
        if m_biso: med_lines.append(f"{m_count}. Bisoprolol: {val_biso}"); m_count += 1
        if m_perin: med_lines.append(f"{m_count}. Perindopril: {val_perin}"); m_count += 1
        if m_arni: med_lines.append(f"{m_count}. ARNI: {val_arni}"); m_count += 1
        if m_metformin: med_lines.append(f"{m_count}. Metformin: {val_metformin}"); m_count += 1
        if m_gliclazide: med_lines.append(f"{m_count}. Gliclazide: {val_gliclazide}"); m_count += 1
        if m_insulin: med_lines.append(f"{m_count}. Insulin: {val_insulin}"); m_count += 1
        if m_prazosin: med_lines.append(f"{m_count}. Prazosin: {val_prazosin}"); m_count += 1
        if m_zincofer: med_lines.append(f"{m_count}. Zincofer: {val_zincofer}"); m_count += 1
        if m_vit: med_lines.append(f"{m_count}. Vitamins: {val_vit}"); m_count += 1
        if m_morphine: med_lines.append(f"{m_count}. Syp Morphine: {val_morphine}"); m_count += 1
        if m_pcm: med_lines.append(f"{m_count}. Paracetamol: {val_pcm}"); m_count += 1
        if med_custom: med_lines.append(f"Additional Meds: {med_custom}")

        rm_pdf_text += "<br/>".join(med_lines)
        if chk_p_reg and pred_regimen_summary:
            rm_pdf_text += f"<br/><br/><b>{pred_regimen_summary.replace(chr(10), '<br/>')}</b>"
        if chk_d_reg and dexa_regimen_summary:
            rm_pdf_text += f"<br/><br/><b>{dexa_regimen_summary.replace(chr(10), '<br/>')}</b>"
        if chk_ste_custom and ste_custom:
            rm_pdf_text += f"<br/><br/><b>• Other Steroid Regime: {ste_custom.replace(chr(10), '<br/>')}</b>"

        rm_pdf_text += "<br/><br/><b>Pre-Admission Medications Withheld / Discontinued:</b><br/>"
        if withheld_home_meds:
            for name, stat, reason in withheld_home_meds:
                r_str = f" (Reason: {reason})" if reason else ""
                rm_pdf_text += f"• {name} — [{stat}]{r_str}<br/>"
        else:
            rm_pdf_text += "• Nil pre-admission home medications withheld or discontinued.<br/>"

        rstory.append(Paragraph(rm_pdf_text, body_style))
        rstory.append(Spacer(1, 4))

        rstory.append(Paragraph("[ 6. FOLLOW-UP PLAN & REFER BACK CRITERIA ]", rh_style))
        rplan_text = (
            f"• <b>TCA AIM Rapid Review Clinic Plan:</b> {aim_clinic_plan}<br/>"
            f"• <b>TCA Other Specialist Clinic Appointments:</b> {other_clinic_plan}<br/>"
            f"• <b>Refer Back / Emergency Return Criteria:</b> {red_flags}<br/><br/>"
            f"<b>Medical Officer:</b> {mo_name1} {f'(VMO: {vmo_name})' if vmo_name else ''} {f'(Incharge: {mo_name2})' if mo_name2 else ''}&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<b>Signature:</b> _______________&nbsp;&nbsp;&nbsp;&nbsp;<b>Date:</b> ________"
        )
        rstory.append(Paragraph(rplan_text, body_style))

        doc.build(rstory)
        return buffer.getvalue()

    ref_docx_bytes = generate_referral_docx()
    ref_pdf_bytes = generate_referral_pdf()

    col_ref_d1, col_ref_d2 = st.columns(2)
    with col_ref_d1:
        st.download_button(
            label="✉️ Download Formatted Referral Letter (.docx)",
            data=ref_docx_bytes,
            file_name=f"Referral_Letter_{rn_mrn if rn_mrn else 'Draft'}.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            **_w_kw(True)
        )
        st.caption("📱 **Mobile Tip**: **Press & Hold (Long Press)** and choose **'Download Linked File'** to keep the app screen open.")

    with col_ref_d2:
        if globals().get("HAS_REPORTLAB", False) and ref_pdf_bytes:
            st.download_button(
                label="✉️ Download Formatted Referral Letter (.pdf)",
                data=ref_pdf_bytes,
                file_name=f"Referral_Letter_{rn_mrn if rn_mrn else 'Draft'}.pdf",
                mime="application/pdf",
                **_w_kw(True)
            )
        else:
            st.info("💡 **PDF Export Note**: Word (.docx) export is ready! To enable PDF downloads, add `reportlab` to your `requirements.txt` file in GitHub.")
