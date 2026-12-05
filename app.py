import re
import zlib
import streamlit as st
import io
import json
import hashlib
import base64
import os
import time

import datetime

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

    # 1. Perindopril
    if ss.get('chk_hm_perin'):
        dose = ss.get('sel_hm_perin_dose', '4 mg OD')
        stat = ss.get('sel_hm_perin_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_perin_reason', '')
        m_name = f'Perindopril {dose}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 2. Entresto
    if ss.get('chk_hm_entresto'):
        dose = ss.get('sel_hm_entresto_dose', '50 mg BD')
        stat = ss.get('sel_hm_entresto_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_entresto_reason', '')
        m_name = f'Entresto (Sacubitril/Valsartan) {dose}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 3. Empagliflozin
    if ss.get('chk_hm_empa'):
        dose = ss.get('sel_hm_empa_dose', '10 mg OD')
        stat = ss.get('sel_hm_empa_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_empa_reason', '')
        m_name = f'Empagliflozin {dose}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 4. Dapagliflozin
    if ss.get('chk_hm_dapa'):
        dose = ss.get('sel_hm_dapa_dose', '10 mg OD')
        stat = ss.get('sel_hm_dapa_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_dapa_reason', '')
        m_name = f'Dapagliflozin {dose}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 5. Atorvastatin
    if ss.get('chk_hm_atorva'):
        dose = ss.get('sel_hm_atorva_dose', '40 mg OD')
        stat = ss.get('sel_hm_atorva_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_atorva_reason', '')
        m_name = f'Atorvastatin {dose}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 6. Metformin
    if ss.get('chk_hm_metformin'):
        dose = ss.get('sel_hm_metformin_dose', '500 mg BD')
        stat = ss.get('sel_hm_metformin_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_metformin_reason', '')
        m_name = f'Metformin {dose}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 7. SC Insulin
    if ss.get('chk_hm_ins'):
        type1 = ss.get('sel_hm_ins_t1', 'SC Actrapid')
        dose1 = ss.get('txt_hm_ins_d1', '8u')
        freq1 = ss.get('sel_hm_ins_f1', 'TDS')
        type2 = ss.get('sel_hm_ins_t2', 'None')
        dose2 = ss.get('txt_hm_ins_d2', '')
        freq2 = ss.get('sel_hm_ins_f2', 'ON')
        stat = ss.get('sel_hm_ins_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_ins_reason', '')
        
        if 'sel_hm_ins_reg' in ss and not ss.get('sel_hm_ins_t1'):
            old_reg = ss.get('sel_hm_ins_reg', 'Actrapid (TDS)')
            old_dose = ss.get('txt_hm_ins_dose', '')
            m_name = f'SC Insulin {old_reg}' + (f' ({old_dose})' if old_dose else '')
        else:
            m_str = f'{type1} {dose1} {freq1}'
            if type2 and type2 != 'None' and dose2.strip():
                m_str += f' + {type2} {dose2} {freq2}'
            m_name = f'SC Insulin ({m_str})'
            
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 8. Gliclazide MR
    if ss.get('chk_hm_glic_mr'):
        dose = ss.get('sel_hm_glic_mr_dose', '60 mg OD')
        stat = ss.get('sel_hm_glic_mr_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_glic_mr_reason', '')
        m_name = f'Gliclazide MR {dose}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 9. Gliclazide Standard
    if ss.get('chk_hm_glic_std'):
        dose = ss.get('sel_hm_glic_std_dose', '80 mg')
        freq = ss.get('sel_hm_glic_std_freq', 'BD')
        stat = ss.get('sel_hm_glic_std_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_glic_std_reason', '')
        m_name = f'Gliclazide {dose} {freq}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 10. Glyprin
    if ss.get('chk_hm_glyprin'):
        stat = ss.get('sel_hm_glyprin_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_glyprin_reason', '')
        m_name = 'Glyprin (Aspirin) 100mg OD'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 11. Spironolactone
    if ss.get('chk_hm_spiro'):
        dose = ss.get('sel_hm_spiro_dose', '25 mg')
        freq = ss.get('sel_hm_spiro_freq', 'OD')
        stat = ss.get('sel_hm_spiro_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_spiro_reason', '')
        m_name = f'Spironolactone {dose} {freq}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 12. Frusemide
    if ss.get('chk_hm_fruse'):
        dose = ss.get('sel_hm_fruse_dose', '40 mg')
        freq = ss.get('sel_hm_fruse_freq', 'OD')
        stat = ss.get('sel_hm_fruse_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_fruse_reason', '')
        m_name = f'Frusemide {dose} {freq}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 13. Amlodipine
    if ss.get('chk_hm_amlo'):
        dose = ss.get('sel_hm_amlo_dose', '10 mg OD')
        stat = ss.get('sel_hm_amlo_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_amlo_reason', '')
        m_name = f'Amlodipine {dose}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 14. Felodipine
    if ss.get('chk_hm_felodipine'):
        dose = ss.get('sel_hm_felod_dose', '5 mg')
        freq = ss.get('sel_hm_felod_freq', 'OD')
        stat = ss.get('sel_hm_felod_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_felod_reason', '')
        m_name = f'Felodipine {dose} {freq}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

    # 15. Bisoprolol
    if ss.get('chk_hm_biso'):
        dose = ss.get('sel_hm_biso_dose', '2.5 mg OD')
        stat = ss.get('sel_hm_biso_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_biso_reason', '')
        m_name = f'Bisoprolol {dose}'
        e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
        home_meds_list.append(e_str)
        if _is_continued_home_med(stat):
            continued_home_meds.append((m_name, stat, reason))
        else:
            withheld_home_meds.append((m_name, stat, reason))

            # 16. Metoprolol
        chk_hm_metop = st.checkbox("Metoprolol", key="chk_hm_metop")
        if chk_hm_metop:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_metop_dose = c_d.selectbox("Dose", ["50 mg", "25 mg", "75 mg", "100 mg"], key="sel_hm_metop_dose")
            hm_metop_freq = c_f.selectbox("Freq", ["OD", "BD"], key="sel_hm_metop_freq")
            hm_metop_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_metop_stat")
            hm_metop_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_metop_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Metoprolol {hm_metop_dose} {hm_metop_freq}"
            entry_str = f"• {med_name} — [{hm_metop_stat}]" + (f" (Reason: {hm_metop_reason})" if hm_metop_reason else "")
            home_meds_list.append(entry_str)
            if _is_continued_home_med(hm_metop_stat):
                continued_home_meds.append((med_name, hm_metop_stat, hm_metop_reason))
            else:
                withheld_home_meds.append((med_name, hm_metop_stat, hm_metop_reason))

        # 17. Carvedilol
        chk_hm_carved = st.checkbox("Carvedilol", key="chk_hm_carved")
        if chk_hm_carved:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_carved_dose = c_d.selectbox("Dose", ["6.25 mg", "3.125 mg", "12.5 mg", "25 mg"], key="sel_hm_carved_dose")
            hm_carved_freq = c_f.selectbox("Freq", ["BD", "OD"], key="sel_hm_carved_freq")
            hm_carved_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_carved_stat")
            hm_carved_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_carved_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Carvedilol {hm_carved_dose} {hm_carved_freq}"
            entry_str = f"• {med_name} — [{hm_carved_stat}]" + (f" (Reason: {hm_carved_reason})" if hm_carved_reason else "")
            home_meds_list.append(entry_str)
            if _is_continued_home_med(hm_carved_stat):
                continued_home_meds.append((med_name, hm_carved_stat, hm_carved_reason))
            else:
                withheld_home_meds.append((med_name, hm_carved_stat, hm_carved_reason))

        # 18. Prazosin
        chk_hm_prazo = st.checkbox("Prazosin", key="chk_hm_prazo")
        if chk_hm_prazo:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_prazo_dose = c_d.selectbox("Dose", ["1 mg", "0.5 mg", "1.5 mg", "2 mg", "2.5 mg", "3 mg", "3.5 mg", "4 mg", "4.5 mg", "5 mg"], key="sel_hm_prazo_dose")
            hm_prazo_freq = c_f.selectbox("Freq", ["BD", "TDS", "QID", "OD"], key="sel_hm_prazo_freq")
            hm_prazo_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_prazo_stat")
            hm_prazo_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_prazo_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Prazosin {hm_prazo_dose} {hm_prazo_freq}"
            entry_str = f"• {med_name} — [{hm_prazo_stat}]" + (f" (Reason: {hm_prazo_reason})" if hm_prazo_reason else "")
            home_meds_list.append(entry_str)
            if _is_continued_home_med(hm_prazo_stat):
                continued_home_meds.append((med_name, hm_prazo_stat, hm_prazo_reason))
            else:
                withheld_home_meds.append((med_name, hm_prazo_stat, hm_prazo_reason))

        # 19. Oral Augmentin
        chk_hm_o_aug = st.checkbox("Oral Augmentin", key="chk_hm_o_aug")
        if chk_hm_o_aug:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_o_aug_dose = c_d.selectbox("Dose", ["625 mg", "375 mg", "1 g"], key="sel_hm_o_aug_dose")
            hm_o_aug_freq = c_f.selectbox("Freq", ["TDS", "OD", "BD"], key="sel_hm_o_aug_freq")
            hm_o_aug_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_o_aug_stat")
            hm_o_aug_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_o_aug_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Oral Augmentin {hm_o_aug_dose} {hm_o_aug_freq}"
            entry_str = f"• {med_name} — [{hm_o_aug_stat}]" + (f" (Reason: {hm_o_aug_reason})" if hm_o_aug_reason else "")
            home_meds_list.append(entry_str)
            if _is_continued_home_med(hm_o_aug_stat):
                continued_home_meds.append((med_name, hm_o_aug_stat, hm_o_aug_reason))
            else:
                withheld_home_meds.append((med_name, hm_o_aug_stat, hm_o_aug_reason))

        # 20. Oral Unasyn
        chk_hm_o_unasyn = st.checkbox("Oral Unasyn (Sultamicillin)", key="chk_hm_o_unasyn")
        if chk_hm_o_unasyn:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_o_unasyn_dose = c_d.selectbox("Dose", ["375 mg", "750 mg"], key="sel_hm_o_unasyn_dose")
            hm_o_unasyn_freq = c_f.selectbox("Freq", ["BD", "TDS"], key="sel_hm_o_unasyn_freq")
            hm_o_unasyn_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_o_unasyn_stat")
            hm_o_unasyn_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_o_unasyn_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Oral Unasyn {hm_o_unasyn_dose} {hm_o_unasyn_freq}"
            entry_str = f"• {med_name} — [{hm_o_unasyn_stat}]" + (f" (Reason: {hm_o_unasyn_reason})" if hm_o_unasyn_reason else "")
            home_meds_list.append(entry_str)
            if _is_continued_home_med(hm_o_unasyn_stat):
                continued_home_meds.append((med_name, hm_o_unasyn_stat, hm_o_unasyn_reason))
            else:
                withheld_home_meds.append((med_name, hm_o_unasyn_stat, hm_o_unasyn_reason))

        # 21. Oral Clindamycin
        chk_hm_o_clinda = st.checkbox("Oral Clindamycin", key="chk_hm_o_clinda")
        if chk_hm_o_clinda:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_o_clinda_dose = c_d.selectbox("Dose", ["300 mg", "150 mg", "450 mg", "600 mg"], key="sel_hm_o_clinda_dose")
            hm_o_clinda_freq = c_f.selectbox("Freq", ["TDS", "QID", "BD"], key="sel_hm_o_clinda_freq")
            hm_o_clinda_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_o_clinda_stat")
            hm_o_clinda_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_o_clinda_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Oral Clindamycin {hm_o_clinda_dose} {hm_o_clinda_freq}"
            entry_str = f"• {med_name} — [{hm_o_clinda_stat}]" + (f" (Reason: {hm_o_clinda_reason})" if hm_o_clinda_reason else "")
            home_meds_list.append(entry_str)
            if _is_continued_home_med(hm_o_clinda_stat):
                continued_home_meds.append((med_name, hm_o_clinda_stat, hm_o_clinda_reason))
            else:
                withheld_home_meds.append((med_name, hm_o_clinda_stat, hm_o_clinda_reason))

        # 22. Oral Cloxacillin
        chk_hm_o_cloxa = st.checkbox("Oral Cloxacillin", key="chk_hm_o_cloxa")
        if chk_hm_o_cloxa:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_o_cloxa_dose = c_d.selectbox("Dose", ["500 mg", "1 g"], key="sel_hm_o_cloxa_dose")
            hm_o_cloxa_freq = c_f.selectbox("Freq", ["QID", "TDS", "BD", "OD"], key="sel_hm_o_cloxa_freq")
            hm_o_cloxa_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_o_cloxa_stat")
            hm_o_cloxa_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_o_cloxa_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Oral Cloxacillin {hm_o_cloxa_dose} {hm_o_cloxa_freq}"
            entry_str = f"• {med_name} — [{hm_o_cloxa_stat}]" + (f" (Reason: {hm_o_cloxa_reason})" if hm_o_cloxa_reason else "")
            home_meds_list.append(entry_str)
            if _is_continued_home_med(hm_o_cloxa_stat):
                continued_home_meds.append((med_name, hm_o_cloxa_stat, hm_o_cloxa_reason))
            else:
                withheld_home_meds.append((med_name, hm_o_cloxa_stat, hm_o_cloxa_reason))

        # 23. Oral Ciprofloxacin
        chk_hm_o_cipro = st.checkbox("Oral Ciprofloxacin", key="chk_hm_o_cipro")
        if chk_hm_o_cipro:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_o_cipro_dose = c_d.selectbox("Dose", ["500 mg", "250 mg", "750 mg"], key="sel_hm_o_cipro_dose")
            hm_o_cipro_freq = c_f.selectbox("Freq", ["BD", "OD"], key="sel_hm_o_cipro_freq")
            hm_o_cipro_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_o_cipro_stat")
            hm_o_cipro_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_o_cipro_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Oral Ciprofloxacin {hm_o_cipro_dose} {hm_o_cipro_freq}"
            entry_str = f"• {med_name} — [{hm_o_cipro_stat}]" + (f" (Reason: {hm_o_cipro_reason})" if hm_o_cipro_reason else "")
            home_meds_list.append(entry_str)
            if _is_continued_home_med(hm_o_cipro_stat):
                continued_home_meds.append((med_name, hm_o_cipro_stat, hm_o_cipro_reason))
            else:
                withheld_home_meds.append((med_name, hm_o_cipro_stat, hm_o_cipro_reason))

        # 24. Custom Home Meds
# 16. Custom Home Meds
    if ss.get('chk_hm_custom') and ss.get('txt_hm_custom_name'):
        m_name = str(ss.get('txt_hm_custom_name', '')).strip()
        stat = ss.get('sel_hm_custom_stat', 'Continue in ward and discharge')
        reason = ss.get('txt_hm_custom_reason', '')
        if m_name:
            e_str = f'• {m_name} — [{stat}]' + (f' (Reason: {reason})' if reason else '')
            home_meds_list.append(e_str)
            if _is_continued_home_med(stat):
                continued_home_meds.append((m_name, stat, reason))
            else:
                withheld_home_meds.append((m_name, stat, reason))

    # Steroids
    pred_summary = ''
    if ss.get('chk_p_reg'):
        p_ind = ss.get('txt_p_ind', 'COPD / Asthma / ILD Flare')
        p_steps = []
        if ss.get('sel_p_f1', 'OD') != 'OFF':
            p_steps.append(f"  - Step 1: Prednisolone {ss.get('sel_p_d1', '30 mg')} {ss.get('sel_p_f1', 'OD')} for {ss.get('sel_p_dur1', '5 days')}")
        if ss.get('sel_p_f2', 'OD') != 'OFF':
            p_steps.append(f"  - Step 2: Then {ss.get('sel_p_d2', '20 mg')} {ss.get('sel_p_f2', 'OD')} for {ss.get('sel_p_dur2', '5 days')}")
        if ss.get('sel_p_f3', 'OD') != 'OFF':
            p_steps.append(f"  - Step 3: Then {ss.get('sel_p_d3', '10 mg')} {ss.get('sel_p_f3', 'OD')} for {ss.get('sel_p_dur3', '5 days')}")
        if ss.get('sel_p_f4', 'OFF') != 'OFF':
            p_steps.append(f"  - Step 4: Then {ss.get('sel_p_d4', '5 mg')} {ss.get('sel_p_f4', 'OD')} for {ss.get('sel_p_dur4', '5 days')}")
        if p_steps:
            pred_summary = f"Oral Prednisolone Regimen (Indication: {p_ind}):\n" + "\n".join(p_steps)

    dexa_summary = ''
    if ss.get('chk_d_reg'):
        d_ind = ss.get('txt_d_ind', 'Brain Edema / Flare')
        d_steps = []
        if ss.get('sel_d_f1', 'OD') != 'OFF':
            d_steps.append(f"  - Step 1: Dexamethasone {ss.get('sel_d_d1', '6 mg')} {ss.get('sel_d_f1', 'OD')} for {ss.get('sel_d_dur1', '5 days')}")
        if ss.get('sel_d_f2', 'OFF') != 'OFF':
            d_steps.append(f"  - Step 2: Then {ss.get('sel_d_d2', '4 mg')} {ss.get('sel_d_f2', 'OD')} for {ss.get('sel_d_dur2', '5 days')}")
        if d_steps:
            dexa_summary = f"Oral Dexamethasone Regimen (Indication: {d_ind}):\n" + "\n".join(d_steps)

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
    if ss.get('chk_in_ceftri'): meds.append(f"IV Ceftriaxone {ss.get('sel_in_ceftri_d', '1g')} {ss.get('sel_in_ceftri_f', 'OD')}")
    if ss.get('chk_in_fortum'): meds.append(f"IV Fortum {ss.get('sel_in_fortum_d', '1g')} {ss.get('sel_in_fortum_f', 'TDS')}")
    if ss.get('chk_in_hcort'): meds.append(f"IV Hydrocortisone {ss.get('sel_in_hcort_d', '100mg')} {ss.get('sel_in_hcort_f', 'TDS')}")
    if ss.get('chk_in_dexain'): meds.append(f"IV Dexamethasone {ss.get('sel_in_dexain_d', '6mg')} {ss.get('sel_in_dexain_f', 'OD')}")
    if ss.get('chk_in_panto'): meds.append(f"IV Pantoprazole {ss.get('sel_in_panto_d', '40mg')} {ss.get('sel_in_panto_f', 'OD')}")
    if ss.get('chk_in_gtn'): meds.append("IV GTN Infusion")
    if ss.get('chk_in_salb'): meds.append(f"Neb Salbutamol {ss.get('sel_in_salb_f', 'QID')}")
    if ss.get('chk_in_comb_neb'): meds.append(f"Neb Combivent {ss.get('sel_in_comb_f', 'QID')}")
    if ss.get('chk_in_gtn_neb'): meds.append("Neb GTN 5mg PRN")
    if ss.get('chk_in_pulm'): meds.append(f"Neb Pulmicort {ss.get('sel_in_pulm_d', '0.5mg BD')}")
    if ss.get('chk_in_acyclo'): meds.append(f"IV Acyclovir {ss.get('sel_in_acyclo_d', '500mg')} {ss.get('sel_in_acyclo_f', 'TDS')}")
    
    # Oral Meds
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
    
    custom = ss.get('txt_inmed_custom', '').strip()
    if custom:
        meds.append(f"Others/Infusions: {custom}")
        
    return ", ".join(meds) if meds else "As prescribed on chart"


def _get_antibiotic_renal_dosing(drug_name, crcl):
    try:
        crcl_val = float(crcl) if crcl is not None else 100.0
    except Exception:
        crcl_val = 100.0
        
    dosing_db = {
        "IV Tazosin (Piperacillin/Tazobactam)": {
            "normal": "4.5g TDS (q8h)",
            "rec": "4.5g TDS" if crcl_val >= 50 else ("3.375g TDS (q8h)" if crcl_val >= 20 else "2.25g TDS (q8h) [or 2.25g BD for severe renal failure]"),
            "hd": "2.25g BD (give 0.75g extra post-HD on dialysis days)",
            "notes": "Monitor renal profile & potassium; extend infusion over 3-4h if critically ill."
        },
        "IV Augmentin (Co-amoxiclav)": {
            "normal": "1.2g TDS (q8h)",
            "rec": "1.2g TDS" if crcl_val >= 30 else ("1.2g BD (q12h)" if crcl_val >= 10 else "1.2g OD or 600mg BD"),
            "hd": "1.2g STAT, then 600mg OD + 600mg post-HD",
            "notes": "Reduce dose in renal impairment to avoid neurotoxicity."
        },
        "IV Meropenem": {
            "normal": "1g TDS (q8h) [2g TDS for meningitis]",
            "rec": "1g TDS" if crcl_val >= 50 else ("1g BD (q12h)" if crcl_val >= 25 else ("500mg BD (q12h)" if crcl_val >= 10 else "500mg OD (q24h)")),
            "hd": "500mg q24h (administer after HD session)",
            "notes": "Preferred in severe ESBL sepsis and intra-abdominal sepsis."
        },
        "IV Cefepime": {
            "normal": "1g–2g BD (q12h)",
            "rec": "1g–2g BD" if crcl_val >= 50 else ("1g BD (q12h)" if crcl_val >= 30 else ("1g OD (q24h)" if crcl_val >= 11 else "500mg OD (q24h)")),
            "hd": "500mg q24h (give dose post-HD)",
            "notes": "Risk of cefepime-induced encephalopathy in unadjusted renal failure."
        },
        "IV Ceftriaxone (Rocephin)": {
            "normal": "1g–2g OD (q24h)",
            "rec": "1g–2g OD (No renal adjustment needed; dual hepatic/biliary elimination)",
            "hd": "1g–2g OD (No supplemental post-HD dose required)",
            "notes": "Max 2g/day if combined renal and hepatic failure."
        },
        "IV / Oral Unasyn (Ampicillin/Sulbactam)": {
            "normal": "1.5g–3g TDS/QID (q6-8h)",
            "rec": "1.5g–3g TDS" if crcl_val >= 50 else ("1.5g–3g BD (q12h)" if crcl_val >= 15 else "1.5g–3g OD (q24h)"),
            "hd": "1.5g q24h (give post-HD)",
            "notes": "Excellent coverage for aspiration pneumonia & intra-abdominal infections."
        },
        "IV Vancomycin": {
            "normal": "15–20 mg/kg q8–12h (Target trough 15–20 mcg/mL)",
            "rec": "15–20 mg/kg q8–12h" if crcl_val >= 50 else ("15–20 mg/kg q24h" if crcl_val >= 20 else "25–30 mg/kg Loading dose, then dose by serum trough levels"),
            "hd": "15–20 mg/kg loading, then dose per post-HD trough levels",
            "notes": "Strict therapeutic drug monitoring (TDM) required."
        },
        "IV / Oral Ciprofloxacin": {
            "normal": "400mg IV BD / 500mg PO BD",
            "rec": "400mg IV BD / 500mg PO BD" if crcl_val >= 50 else ("400mg IV BD / 500mg PO BD" if crcl_val >= 30 else "200–400mg IV OD / 250–500mg PO OD"),
            "hd": "250–500mg PO OD / 200–400mg IV OD post-HD",
            "notes": "Adjust dose in CKD Stage 4/5."
        },
        "IV / Oral Levofloxacin": {
            "normal": "500mg–750mg OD",
            "rec": "500mg–750mg OD" if crcl_val >= 50 else ("500mg initial, then 250mg q24h" if crcl_val >= 20 else "500mg initial, then 250mg q48h"),
            "hd": "500mg initial, then 250mg q48h post-HD",
            "notes": "Atypical pneumonia & pyelonephritis dosing."
        },
        "IV Ceftazidime (Fortum)": {
            "normal": "1g–2g TDS (q8h)",
            "rec": "1g–2g TDS" if crcl_val >= 51 else ("1g BD (q12h)" if crcl_val >= 31 else ("1g OD (q24h)" if crcl_val >= 16 else ("500mg OD (q24h)" if crcl_val >= 6 else "500mg q48h"))),
            "hd": "1g loading, then 500mg post-HD",
            "notes": "Pseudomonas coverage."
        },
        "IV Acyclovir": {
            "normal": "5–10 mg/kg q8h",
            "rec": "5–10 mg/kg q8h" if crcl_val >= 50 else ("5–10 mg/kg q12h" if crcl_val >= 25 else ("5–10 mg/kg q24h" if crcl_val >= 10 else "2.5–5 mg/kg q24h")),
            "hd": "2.5–5 mg/kg q24h post-HD",
            "notes": "Ensure adequate IV hydration to prevent crystal nephropathy."
        }
    }
    return dosing_db.get(drug_name, {
        "normal": "Standard Dosing",
        "rec": "Consult clinical pharmacist for renal dosing",
        "hd": "Dose post-HD",
        "notes": "Monitor renal profile."
    })


def _get_active_problem_list_summary(ss):
    probs = []
    # Primary
    if ss.get('chk_p_ccf'): probs.append("Decompensated Heart Failure")
    if ss.get('chk_p_apo'): probs.append("Acute Pulmonary Edema")
    if ss.get('chk_p_copd'): probs.append("Acute Exacerbation of COPD / Asthma")
    if ss.get('chk_p_bronch'): probs.append(f"Bronchiectasis ({ss.get('sel_bronch_type', '')})".strip())
    if ss.get('chk_p_ild'): probs.append(f"ILD ({ss.get('sel_ild_type', '')})".strip())
    if ss.get('chk_p_sepsis'): probs.append(f"Severe Sepsis 2° to {ss.get('txt_sepsis_source', '')}".strip())
    if ss.get('chk_p_poisoning'): probs.append(f"Poisoning: {ss.get('txt_poisoning_detail', '')}".strip())
    if ss.get('chk_p_pneu'): probs.append(f"Pneumonia ({ss.get('sel_pneu_type', '')})".strip())
    if ss.get('chk_p_snake'): probs.append(f"Snake Envenomation: {ss.get('txt_snake_detail', '')}".strip())
    if ss.get('chk_p_acs'): probs.append(f"ACS ({ss.get('sel_acs_type', '')})".strip())
    if ss.get('chk_s_acs'): probs.append("Secondary ACS")
    if ss.get('chk_p_pe'): probs.append(f"Pulmonary Embolism ({ss.get('sel_pe_cat', '')})".strip())
    if ss.get('chk_p_stroke_pri'): probs.append(f"Acute Stroke ({ss.get('sel_stroke_type', '')})".strip())
    if ss.get('chk_p_withdrawal'): probs.append(f"Drug Withdrawal ({ss.get('sel_withdrawal_type', '')})".strip())
    if ss.get('chk_p_seizure'): probs.append(f"Seizures ({ss.get('sel_seizure_type', '')})".strip())
    if ss.get('txt_other_primary', '').strip(): probs.append(ss.get('txt_other_primary').strip())
    
    # Secondary
    if ss.get('chk_s_aki'): probs.append(f"AKI ({ss.get('txt_aki_cause', 'Diagnosed')})".strip())
    if ss.get('chk_s_ards'): probs.append(f"ARDS ({ss.get('sel_ards_sev', 'Diagnosed')})".strip())
    if ss.get('chk_s_rv_dys'): probs.append("RV Dysfunction / Failure")
    if ss.get('chk_s_arrhythmia'): probs.append(f"Arrhythmia ({ss.get('txt_arrhythmia_detail', 'Diagnosed')})".strip())
    if ss.get('chk_s_stroke'): probs.append("Secondary Stroke")
    if ss.get('chk_s_pe_sec'): probs.append("Secondary PE")
    if ss.get('txt_other_secondary', '').strip(): probs.append(ss.get('txt_other_secondary').strip())
    
    # Comorbidities
    if ss.get('chk_c_hf'): probs.append(f"HF ({ss.get('sel_hf_stage', '')})".strip())
    if ss.get('chk_c_ckd_early'): probs.append(f"CKD ({ss.get('sel_ckd_stage_early', '')})".strip())
    if ss.get('chk_c_esrf'): probs.append(f"ESRF ({ss.get('sel_esrf_cat', '')})".strip())
    if ss.get('chk_c_cad'): probs.append("CAD / ASCVD")
    if ss.get('chk_c_dm'): probs.append("Diabetes Mellitus")
    if ss.get('chk_c_htn'): probs.append("Hypertension")
    if ss.get('txt_other_comorb', '').strip(): probs.append(ss.get('txt_other_comorb').strip())
    
    return ", ".join(probs) if probs else "Nil active acute problems selected"



def calc_ckd_epi_2021(scr_umol, age, is_female):
    if scr_umol <= 0 or age <= 0:
        return 0.0
    scr_mgdl = scr_umol / 88.4
    if is_female:
        kappa = 0.7
        alpha = -0.241
        gender_factor = 1.012
    else:
        kappa = 0.9
        alpha = -0.302
        gender_factor = 1.0
    
    ratio = scr_mgdl / kappa
    min_ratio = min(ratio, 1.0)
    max_ratio = max(ratio, 1.0)
    
    egfr = 142.0 * (min_ratio ** alpha) * (max_ratio ** -1.200) * (0.9938 ** age) * gender_factor
    return round(egfr, 1)

def _get_active_problem_list_summary(ss):
    probs = []
    # Primary
    if ss.get('chk_p_ccf'): probs.append("Decompensated Heart Failure")
    if ss.get('chk_p_apo'): probs.append("Acute Pulmonary Edema")
    if ss.get('chk_p_copd'): probs.append("Acute Exacerbation of COPD / Asthma")
    if ss.get('chk_p_bronch'): probs.append(f"Bronchiectasis ({ss.get('sel_bronch_type', '')})".strip())
    if ss.get('chk_p_ild'): probs.append(f"ILD ({ss.get('sel_ild_type', '')})".strip())
    if ss.get('chk_p_sepsis'): probs.append(f"Severe Sepsis 2° to {ss.get('txt_sepsis_source', '')}".strip())
    if ss.get('chk_p_poisoning'): probs.append(f"Poisoning: {ss.get('txt_poisoning_detail', '')}".strip())
    if ss.get('chk_p_pneu'): probs.append(f"Pneumonia ({ss.get('sel_pneu_type', '')})".strip())
    if ss.get('chk_p_snake'): probs.append(f"Snake Envenomation: {ss.get('txt_snake_detail', '')}".strip())
    if ss.get('chk_p_acs'): probs.append(f"ACS ({ss.get('sel_acs_type', '')})".strip())
    if ss.get('chk_s_acs'): probs.append("Secondary ACS")
    if ss.get('chk_p_pe'): probs.append(f"Pulmonary Embolism ({ss.get('sel_pe_cat', '')})".strip())
    if ss.get('chk_p_stroke_pri'): probs.append(f"Acute Stroke ({ss.get('sel_stroke_type', '')})".strip())
    if ss.get('chk_p_withdrawal'): probs.append(f"Drug Withdrawal ({ss.get('sel_withdrawal_type', '')})".strip())
    if ss.get('chk_p_seizure'): probs.append(f"Seizures ({ss.get('sel_seizure_type', '')})".strip())
    if ss.get('txt_other_primary', '').strip(): probs.append(ss.get('txt_other_primary').strip())
    
    # Secondary
    if ss.get('chk_s_aki'): probs.append(f"AKI ({ss.get('txt_aki_cause', 'Diagnosed')})".strip())
    if ss.get('chk_s_ards'): probs.append(f"ARDS ({ss.get('sel_ards_sev', 'Diagnosed')})".strip())
    if ss.get('chk_s_rv_dys'): probs.append("RV Dysfunction / Failure")
    if ss.get('chk_s_arrhythmia'): probs.append(f"Arrhythmia ({ss.get('txt_arrhythmia_detail', 'Diagnosed')})".strip())
    if ss.get('chk_s_stroke'): probs.append("Secondary Stroke")
    if ss.get('chk_s_pe_sec'): probs.append("Secondary PE")
    if ss.get('txt_other_secondary', '').strip(): probs.append(ss.get('txt_other_secondary').strip())
    
    # Comorbidities
    if ss.get('chk_c_hf'): probs.append(f"HF ({ss.get('sel_hf_stage', '')})".strip())
    if ss.get('chk_c_ckd_early'): probs.append(f"CKD ({ss.get('sel_ckd_stage_early', '')})".strip())
    if ss.get('chk_c_esrf'): probs.append(f"ESRF ({ss.get('sel_esrf_cat', '')})".strip())
    if ss.get('chk_c_cad'): probs.append("CAD / ASCVD")
    if ss.get('chk_c_dm'): probs.append("Diabetes Mellitus")
    if ss.get('chk_c_htn'): probs.append("Hypertension")
    if ss.get('txt_other_comorb', '').strip(): probs.append(ss.get('txt_other_comorb').strip())
    
    return ", ".join(probs) if probs else "Nil active acute problems selected"

def _cb_copy_live_into(target_key):
    active_prob_str = _get_active_problem_list_summary(st.session_state)
    l_hr = st.session_state.get('num_hr_bpm', 90)
    l_sbp = st.session_state.get('num_sbp_mmHg', 120)
    l_dbp = st.session_state.get('num_dbp_mmHg', 80)
    l_rr = st.session_state.get('num_rr_min', 18)
    l_spo2 = st.session_state.get('num_spo2_pct', 98)
    l_fio2 = st.session_state.get('num_fio2_pct', 21)
    l_target_map = st.session_state.get('num_target_map', 65)
    
    l_map = round(l_dbp + (l_sbp - l_dbp) / 3.0, 1) if l_sbp > 0 else 0.0
    l_si = round(l_hr / l_sbp, 2) if l_sbp > 0 else 0.0
    l_sf = round((l_spo2 / l_fio2) * 100.0, 1) if l_fio2 > 0 else 0.0
    l_rox = round((l_spo2 / l_fio2) / (l_rr if l_rr > 0 else 1.0), 2) if l_fio2 > 0 else 0.0
    
    try:
        l_pao2 = float(st.session_state.get('num_pao2_mmhg', 0) or 0)
    except Exception:
        l_pao2 = 0.0
    try:
        l_paco2 = float(st.session_state.get('num_paco2_mmhg', 0) or 0)
    except Exception:
        l_paco2 = 0.0

    l_pf = round(l_pao2 / (l_fio2 / 100.0), 1) if (l_pao2 > 0 and l_fio2 > 0) else None
    l_aa = round(((713.0 * (l_fio2 / 100.0)) - (l_paco2 / 0.8)) - l_pao2, 1) if (l_pao2 > 0 and l_paco2 > 0) else None
    
    l_gcs_stat = st.session_state.get('sel_gcs_status', 'Active / Alert')
    l_gcs_num = st.session_state.get('num_gcs_score', 15)
    l_peri = st.session_state.get('sel_periphery_status', 'Warm')
    l_crt = st.session_state.get('num_crt_sec', 2.0)
    l_lactate = st.session_state.get('num_serum_lactate', 1.2)
    
    l_pocus_h = st.session_state.get('txt_pocus_heart', '')
    l_pocus_l = st.session_state.get('txt_pocus_lung', '')
    l_pocus_v = st.session_state.get('txt_pocus_vessels', '')
    pocus_str = f"Cardiac: {l_pocus_h or 'EF normal'} | Lung: {l_pocus_l or 'A-lines'} | Vessels: {l_pocus_v or 'IVC collapsible'}"
    
    l_ino_list = st.session_state.get('mult_inotropes_ward', [])
    l_ino_rem = st.session_state.get('txt_inotropes_remarks', '')
    ino_str = ", ".join(l_ino_list) if l_ino_list else "Nil"
    if l_ino_rem: ino_str += f" ({l_ino_rem})"
    
    l_o2_mod = st.session_state.get('sel_max_o2', 'Room Air')
    l_o2_fio2 = st.session_state.get('txt_max_fio2', '21')
    o2_str = f"{l_o2_mod} (FiO2 {l_o2_fio2}%)"
    
    l_meds = st.session_state.get('txt_inmed_custom', '')
    meds_str = l_meds if l_meds else "As prescribed on chart"
    
    l_ecg = st.session_state.get('txt_ecg', '')
    l_cxr = st.session_state.get('txt_cxr', '')
    ix_str = f"ECG: {l_ecg or 'Normal'} | CXR: {l_cxr or 'Clear'}" + (f" | P/F: {l_pf}" if l_pf else "") + (f" | A-a: {l_aa}" if l_aa else "")
    
    l_resus = st.session_state.get('sel_resus_status', 'Full Code')
    
    st.session_state[target_key] = (
        f"• 1. Problem List: {active_prob_str}\n"
        f"• 2. VS: HR {l_hr} bpm, BP {l_sbp}/{l_dbp} mmHg (MAP {l_map} mmHg, Target ≥{l_target_map}), Shock Index {l_si}, RR {l_rr}/min, SpO2 {l_spo2}% (FiO2 {l_fio2}%, S/F {l_sf}, ROX {l_rox})\n"
        f"• 3. Pt Gen & Perfusion: Mental Status: {l_gcs_stat} (GCS {l_gcs_num}/15), Periphery: {l_peri}, CRT {l_crt}s, Lactate {l_lactate} mmol/L\n"
        f"• 4. POCUS: {pocus_str}\n"
        f"• 5. Inotropes: {ino_str}\n"
        f"• 6. Oxygen Therapy: {o2_str}\n"
        f"• 7. IV & Oral Meds: {meds_str}\n"
        f"• 8. Ix Reviewed: {ix_str}\n"
        f"• 9. Family & Plan: Resus: {l_resus} | Plan: Continue current care"
    )

def _cb_blank_template_into(target_key):
    active_prob_str = _get_active_problem_list_summary(st.session_state)
    st.session_state[target_key] = (
        f"• 1. Problem List: {active_prob_str}\n"
        "• 2. VS: HR __ bpm, BP __/__ mmHg (MAP __ mmHg), RR __/min, SpO2 __% (FiO2 __%)\n"
        "• 3. Pt Gen & Perfusion: Mental Status: __ (GCS __/15), CRT __s, Lactate __ mmol/L\n"
        "• 4. POCUS: Cardiac: __ | Lung: __ | IVC: __ | PLR: __\n"
        "• 5. Inotropes: Nil / __\n"
        "• 6. Oxygen Therapy: Room Air / __\n"
        "• 7. IV & Oral Meds: __\n"
        "• 8. Ix Reviewed: Labs: __ | ABG: __ | CXR: __\n"
        "• 9. Family & Plan: Resus: __ | Plan: 1. __ 2. __"
    )

def _cb_add_followup_review():
    cur = st.session_state.get('followup_review_count', 2)
    st.session_state['followup_review_count'] = cur + 1

def _cb_compile_builder(text_key, prefix_key):
    prob = st.session_state.get(f'txt_{prefix_key}_prob', '').strip()
    vs = st.session_state.get(f'txt_{prefix_key}_vs', '').strip()
    gen = st.session_state.get(f'txt_{prefix_key}_gen', '').strip()
    poc = st.session_state.get(f'txt_{prefix_key}_pocus', '').strip()
    ino = st.session_state.get(f'txt_{prefix_key}_ino', '').strip()
    o2 = st.session_state.get(f'txt_{prefix_key}_o2', '').strip()
    med = st.session_state.get(f'txt_{prefix_key}_meds', '').strip()
    ix = st.session_state.get(f'txt_{prefix_key}_ix', '').strip()
    fam = st.session_state.get(f'txt_{prefix_key}_plan', '').strip()
    
    parts = []
    if prob: parts.append(f"• 1. Problem List: {prob}")
    if vs: parts.append(f"• 2. VS: {vs}")
    if gen: parts.append(f"• 3. Pt Gen & Perfusion: {gen}")
    if poc: parts.append(f"• 4. POCUS: {poc}")
    if ino: parts.append(f"• 5. Inotropes: {ino}")
    if o2: parts.append(f"• 6. Oxygen Therapy: {o2}")
    if med: parts.append(f"• 7. IV & Oral Meds: {med}")
    if ix: parts.append(f"• 8. Ix Reviewed: {ix}")
    if fam: parts.append(f"• 9. Family & Plan: {fam}")
    
    if parts:
        st.session_state[text_key] = "\n".join(parts)


try:
    import pandas as pd
except ImportError:
    pd = None

import docx
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls

HAS_REPORTLAB = False
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    HAS_REPORTLAB = True
except Exception:
    HAS_REPORTLAB = False

def _get_p_u(item):
    if isinstance(item, (list, tuple)):
        p = str(item[0]) if len(item) > 0 else ''
        u = str(item[1]) if len(item) > 1 else ''
        return p, u
    return str(item), ''

def _unpack_lab_input(item):
    if not isinstance(item, (list, tuple)):
        return '', '', '', '', '', '', ''
    if len(item) == 7:
        return str(item[0]), str(item[1]), str(item[2]), str(item[3]), str(item[4]), str(item[5]), str(item[6])
    elif len(item) == 5:
        return '', '', str(item[0]), str(item[1]), str(item[2]), str(item[3]), str(item[4])
    else:
        vals = [str(x) if x is not None else '' for x in item] + [''] * 7
        return vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6]

st.set_page_config(
    page_title="AIM Rapid Review Clinic Discharge & Referral Portal v80",
    page_icon="🏥",
    layout="wide"
)

def _reset_all_session_state():
    st.session_state.clear()

# --- Ward Access Passcode & Security Lock ---
if "ward_passcode" not in st.session_state:
    st.session_state["ward_passcode"] = "AIM2026"

if "authenticated" not in st.session_state:
    st.session_state["authenticated"] = False

if "last_activity_time" not in st.session_state:
    st.session_state["last_activity_time"] = time.time()

if "timeout_mins" not in st.session_state:
    st.session_state["timeout_mins"] = 15

# Check Automatic Session Timeout
now_time = time.time()
if st.session_state.get("authenticated", False):
    timeout_val = st.session_state.get("timeout_mins", 15)
    if timeout_val > 0:
        elapsed_sec = now_time - st.session_state.get("last_activity_time", now_time)
        if elapsed_sec > (timeout_val * 60):
            st.session_state["authenticated"] = False
            st.session_state["timed_out"] = True
            st.session_state["timeout_elapsed_mins"] = int(elapsed_sec / 60)
        else:
            st.session_state["last_activity_time"] = now_time

# Sidebar Security Panel
with st.sidebar:
    st.markdown("### 🔒 Ward Security Controls")
    if st.session_state["authenticated"]:
        st.success("🟢 Status: Portal Unlocked")
        
        # Timeout Setting Dropdown
        timeout_options = {
            "15 minutes (Default)": 15,
            "5 minutes": 5,
            "10 minutes": 10,
            "30 minutes": 30,
            "Disabled": 0
        }
        cur_mins = st.session_state.get("timeout_mins", 15)
        default_idx = 0
        opt_keys = list(timeout_options.keys())
        for idx, key_name in enumerate(opt_keys):
            if timeout_options[key_name] == cur_mins:
                default_idx = idx
                break
        
        sel_timeout_str = st.selectbox(
            "⏱️ Auto-Lock Inactivity Timeout",
            opt_keys,
            index=default_idx,
            key="sel_timeout_opt"
        )
        st.session_state["timeout_mins"] = timeout_options[sel_timeout_str]
        
        if st.button("🔒 Lock Portal / Log Out", use_container_width=True):
            st.session_state["authenticated"] = False
            st.rerun()
            
        st.markdown("---")
        with st.expander("🔑 Change Ward Passcode"):
            new_pass = st.text_input("New Passcode", type="password", key="txt_new_pass_val")
            if st.button("Update Passcode", use_container_width=True):
                if new_pass.strip():
                    st.session_state["ward_passcode"] = new_pass.strip()
                    st.success("Passcode updated successfully!")
                else:
                    st.error("Passcode cannot be blank.")
    else:
        st.warning("🔴 Status: Portal Locked")

# Passcode Gate Check
if not st.session_state.get("authenticated", False):
    st.markdown("## 🔐 Ward Access Passcode Required")
    
    if st.session_state.get("timed_out", False):
        st.warning(f"⏰ **Session Timed Out**: Portal was automatically locked after {st.session_state.get('timeout_elapsed_mins', 15)} minutes of inactivity to protect patient confidentiality. Enter passcode to resume.")
    else:
        st.info("🏥 **AIM Discharge & Referral Portal** — Access is restricted to authorized medical officers. Please enter the Ward Access Passcode below to unlock patient records.")
    
    col_l1, col_l2 = st.columns([2, 1])
    with col_l1:
        input_pass = st.text_input("Enter Ward Access Passcode", type="password", key="txt_ward_pass_entry")
    with col_l2:
        st.write("")
        st.write("")
        if st.button("🔓 Unlock Portal", use_container_width=True):
            if input_pass == st.session_state.get("ward_passcode", "AIM2026"):
                st.session_state["authenticated"] = True
                st.session_state["timed_out"] = False
                st.session_state["last_activity_time"] = time.time()
                st.success("Access Granted! Loading portal...")
                st.rerun()
            else:
                st.error("❌ Incorrect Passcode. (Default Passcode: AIM2026)")
    st.caption("💡 *Default Passcode: **AIM2026** (Can be customized in the Ward Security Controls sidebar).*")
    st.stop()

# --- Save / Load Session Draft Expander ---
with st.expander("💾 Save / Load Session Draft (Backup & Restore Work)", expanded=False):
    st.caption("⚡ **Choose from 2 draft backup & restore methods below:**")
    
    tab_d1, tab_d2 = st.tabs([
        "📄 Standard Draft File (.json — No Password)",
        "🔒 Encrypted Draft File (.json — Password Protected)"
    ])
    
    # Build current session state draft dictionary
    draft_dict = {}
    for k, v in st.session_state.items():
        if _is_system_or_widget_key(k):
            continue
        if isinstance(v, (str, int, float, bool, list, dict)):
            draft_dict[k] = v
        elif hasattr(v, 'strftime'):
            draft_dict[k] = v.strftime('%Y-%m-%d')

    rn_val = st.session_state.get('rn_mrn', 'Draft')
    
    # TAB 1: STANDARD DRAFT FILE (UNENCRYPTED)
    with tab_d1:
        c_std1, c_std2 = st.columns(2)
        with c_std1:
            st.markdown("**Download Standard Draft File (.json)**")
            st.caption("Standard  file that downloads in 1 click and restores in 1 click without any password requirement.")
            std_draft_bytes = json.dumps(draft_dict, indent=2).encode('utf-8')
            st.download_button(
                label="💾 Download Standard Draft (.json)",
                data=std_draft_bytes,
                file_name=f"AIM_Draft_{rn_val if rn_val else 'Patient'}_Standard.json",
                mime="application/json",
                use_container_width=True
            )
            st.caption("📱 **Mobile/Tablet Tip**: On phones/iPads, **Press & Hold (Long Press)** the button and select **'Download Linked File'** so the browser downloads it in background without navigating away from the app.")

            
        with c_std2:
            st.markdown("**Restore Standard Draft File (.json)**")
            st.caption("Upload a standard  draft file to restore your patient form.")
            std_uploaded_file = st.file_uploader("Select standard .json draft file", type=["json"], key="upl_std_draft_file")
            if std_uploaded_file is not None:
                if st.button("📂 Apply Standard Draft to Form", use_container_width=True):
                    try:
                        std_uploaded_file.seek(0)
                        raw_payload = json.load(std_uploaded_file)
                        if isinstance(raw_payload, dict) and raw_payload.get("encrypted"):
                            st.warning("⚠️ This file is password-encrypted. Please use Tab 2 ('Encrypted Draft File') to enter password.")
                        elif isinstance(raw_payload, dict):
                            _apply_draft_to_session_state(raw_payload)
                            st.success("✅ Standard draft loaded successfully! Form updated.")
                            st.rerun()
                        else:
                            st.error("❌ Invalid draft JSON format.")
                    except Exception as ex:
                        st.error(f"❌ Failed to load file: {ex}")

    # TAB 2: PASSWORD-PROTECTED ENCRYPTED DRAFT
    with tab_d2:
        show_pwd = st.checkbox("👁️ Show Passwords (Unmask text to check for typos)", key="chk_show_passwords")
        pwd_field_type = "default" if show_pwd else "password"
        
        c_enc1, c_enc2 = st.columns(2)
        with c_enc1:
            st.markdown("**Save Encrypted Draft File (.json)**")
            st.caption("Protects patient data inside the JSON file with SHA-256 encryption.")
            save_draft_pass = st.text_input("Set Draft Encryption Password", type=pwd_field_type, key="txt_save_draft_passcode")
            if save_draft_pass.strip():
                enc_payload = _encrypt_draft_data(draft_dict, save_draft_pass.strip())
                enc_json_bytes = json.dumps(enc_payload, indent=2).encode('utf-8')
            else:
                enc_json_bytes = json.dumps(draft_dict, indent=2).encode('utf-8')
            
            st.download_button(
                label="🔒 Download Encrypted Draft (.json)",
                data=enc_json_bytes,
                file_name=f"AIM_Draft_{rn_val if rn_val else 'Patient'}_Encrypted.json",
                mime="application/json",
                use_container_width=True
            )
            st.caption("📱 **Mobile/Tablet Tip**: On phones/iPads, **Press & Hold (Long Press)** the button and select **'Download Linked File'** so the browser downloads it in background without navigating away from the app.")

            
        with c_enc2:
            st.markdown("**Restore Encrypted Draft File (.json)**")
            st.caption("Upload your encrypted  file and enter your password.")
            enc_uploaded_file = st.file_uploader("Select encrypted .json file", type=["json"], key="upl_enc_draft_file")
            if enc_uploaded_file is not None:
                try:
                    enc_uploaded_file.seek(0)
                    raw_payload = json.load(enc_uploaded_file)
                    if isinstance(raw_payload, dict) and raw_payload.get("encrypted"):
                        st.info("🔒 **This draft is password-protected.** Enter the password used when saving.")
                        load_draft_pass = st.text_input("Enter Draft Decryption Password", type=pwd_field_type, key="txt_enc_load_passcode")
                        if st.button("🔓 Decrypt & Apply Encrypted Draft", use_container_width=True):
                            if not load_draft_pass.strip():
                                st.warning("⚠️ Please enter your decryption password.")
                            else:
                                try:
                                    decrypted_data = _decrypt_draft_data(raw_payload, load_draft_pass.strip())
                                    _apply_draft_to_session_state(decrypted_data)
                                    st.success("✅ Draft decrypted and loaded successfully! Form updated.")
                                    st.rerun()
                                except Exception as e:
                                    st.error("❌ Decryption failed: Password mismatch or file corrupted. Try enabling '👁️ Show Passwords' above to check for typos or capitalization.")
                    else:
                        if st.button("📂 Apply Unencrypted Draft to Form", use_container_width=True):
                            _apply_draft_to_session_state(raw_payload)
                            st.success("✅ Draft loaded successfully! Form updated.")
                            st.rerun()
                except Exception as e:
                    st.error(f"❌ Failed to parse draft file: {e}")

col_title, col_reset = st.columns([3.5, 1])
with col_title:
    st.title("🏥 Acute Internal Medicine — Discharge & Referral Portal")
    st.caption("Customized for AIM patients & Rapid Review Clinic | Fast, Structured & HIPAA/PDPA Offline Ready")
with col_reset:
    st.write("")
    st.button("🧹 Clear All / Reset Form", on_click=_reset_all_session_state, use_container_width=True)

# Tabs for input
tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs([
    "1. Demographics",
    "2. Problem List & Comorbidities",
    "3. Presentation & Initial Acute Interventions",
    "4. Ward Clinical Progress, Haemodynamics & Daily Rounds",
    "5. Lab & Imaging Trends",
    "6. Discharge Medications",
    "7. Review & Export"
])

with tab1:
    st.header("1. Patient Demographics")
    col1, col2 = st.columns(2)
    with col1:
        patient_name = st.text_input("Patient Full Name", value="", key="patient_name")
        rn_mrn = st.text_input("RN / MRN", value="", key="rn_mrn")
        ic_passport = st.text_input("NRIC / Passport No.", value="", key="ic_passport")
        age_sex = st.text_input("Age/Gender", value="", key="age_sex")
        contact_num = st.text_input("Patient/Caretaker Contact No.", value="", key="contact_num")
        caretaker = st.text_input("Caretaker Name & Relationship", value="", key="caretaker")
    with col2:
        adm_date = st.date_input("Admission Date", key="adm_date")
        dis_date = st.date_input("Date of Discharge", key="dis_date")
        referral_place = st.selectbox(
            "Referral Source", 
            ["ED", "Private Hospital/Private Clinic", "Klinik Kesihatan (KK)", "Ambulance", "Transfer from Other Wards HBM", "Transfer from Hospitals Cluster Perai", "Transfer from Hospitals of different Clusters", "Others"],
            key="referral_place"
        )
        referral_other = st.text_input("Specify Source", value="", key="referral_other")
        ward_bed = st.text_input("Ward / Bed No.", value="", key="ward_bed")
        vmo_name = st.text_input("Visiting Medical Officer (VMO)", value="", key="txt_vmo_name", placeholder="e.g. Dr Carmen Koay Gaik Bee / Visiting Specialist")
        attending_dr = st.text_input("Attending Doctor / Team", value="", key="attending_dr")
        subspec_team = st.text_input("Subspecialty Team(s) Involved", value="", key="subspec_team")
        address = st.text_area("Patient Address", value="", key="address")
        st.markdown("---")
        st.markdown("### 🏥 Department / Hospital Logo")
        logo_file = st.file_uploader("Upload Hospital / Department Logo (Optional PNG/JPG for exports)", type=["png", "jpg", "jpeg"], key="upl_logo")
        if logo_file:
            st.image(logo_file, caption="Hospital Logo Preview", width=150)

with tab2:
    st.header("2. Problem List & Clinical Diagnoses")
    st.info("💡 Sub-options appear dynamically ONLY when a problem is checked.")
    st.subheader("Primary Diagnosis/Problems")
    col_p1, col_p2 = st.columns(2)
    with col_p1:
        p_ccf = st.checkbox("Decompensated Heart Failure", key="chk_p_ccf")
        p_apo = st.checkbox("Acute Pulmonary Edema", key="chk_p_apo")
        p_copd = st.checkbox("Acute Exacerbation of COPD / Asthma", key="chk_p_copd")
        
        p_bronch = st.checkbox("Acute Exacerbation of Bronchiectasis", key="chk_p_bronch")
        bronch_type = ""
        bronch_detail = ""
        if p_bronch:
            bronch_type = st.selectbox("Bronchiectasis Status", ["Infective", "Non-Infective"], key="sel_bronch_type")
            bronch_detail = st.text_input("Organism/source", value="", key="txt_bronch_detail")

        p_ild = st.checkbox("Acute Exacerbation of Interstitial Lung Disease (ILD)", key="chk_p_ild")
        ild_type = ""
        ild_detail = ""
        if p_ild:
            ild_type = st.selectbox("ILD Status", ["Infective", "Non-Infective/Acute Flare"], key="sel_ild_type")
            ild_detail = st.text_input("Subtype (e.g. post infectious/IPF / CTD-ILD)", value="", key="txt_ild_detail")
        
        p_sepsis = st.checkbox("Severe Sepsis/septic shock", key="chk_p_sepsis")
        sepsis_source = ""
        if p_sepsis:
            sepsis_source = st.text_input("Sepsis Source", value="", key="txt_sepsis_source")

        p_poisoning = st.checkbox("Acute Poisoning", key="chk_p_poisoning")
        poisoning_detail = ""
        if p_poisoning:
            poisoning_detail = st.text_input("Specify Agent/Poisoning Details", value="", key="txt_poisoning_detail")

        p_withdrawal = st.checkbox("Drug / Substance Withdrawal", key="chk_p_withdrawal")
        withdrawal_type = ""
        if p_withdrawal:
            withdrawal_type = st.text_input("substance type/amphetamine/opiod/toxidromes", value="", key="sel_withdrawal_type")

    with col_p2:
        p_pneu = st.checkbox("Severe Pneumonia", key="chk_p_pneu")
        pneu_type = ""
        pneu_detail = ""
        if p_pneu:
            pneu_type = st.selectbox("Pneumonia Etiology", ["Not Specified", "Viral", "Bacterial", "fungi", "tuberculosis", "Atypical", "Others"], key="sel_pneu_type")
            pneu_detail = st.text_input("Organism / source", value="", key="txt_pneu_detail")

        p_snake = st.checkbox("Snake Bite with Envenomation", key="chk_p_snake")
        snake_detail = ""
        if p_snake:
            snake_detail = st.text_input("Snake type/Local or Systemic Envenomation", value="", key="txt_snake_detail")

        p_acs = st.checkbox("Acute Coronary Syndrome (ACS)", key="chk_p_acs")
        acs_type = ""
        acs_timi = ""
        if p_acs:
            acs_type = st.selectbox("ACS Type", ["UA", "NSTEMI", "STEMI"], key="sel_acs_type")
            acs_timi = st.text_input("TIMI Score", value="", key="txt_acs_timi")

        s_acs = st.checkbox("Secondary Acute Coronary Syndrome", key="chk_s_acs")
        
        p_pe = st.checkbox("Pulmonary Embolism (PE)", key="chk_p_pe")
        pe_category = ""
        pe_resp_mod = ""
        if p_pe:
            pe_category = st.selectbox(
                "2026 Acute PE Clinical Category (A–E)", 
                [
                    "Category A: Low Risk - Subclinical / Asymptomatic",
                    "Category B1: Symptomatic — Subsegmental (Single/multiple)",
                    "Category B2: Symptomatic — Non-subsegmental",
                    "Category C1: Low-Intermediate Risk - Normal Biomarkers & No RV Dysfunction",
                    "Category C2: Intermediate-High Risk - Elevated Cardiac Biomarkers",
                    "Category D1: Incipient Cardiopulmonary Failure — Transient hypotension",
                    "Category D2: Incipient Cardiopulmonary Failure — Normotensive shock",
                    "Category E1: Cardiopulmonary Failure — Recurrent/persistent hypotension",
                    "Category E2: Cardiopulmonary Failure — Refractory shock or cardiac arrest",
                ],
                key="sel_pe_cat_2026"
            )
            pe_resp_mod = st.selectbox(
                "Respiratory Modifier (+/- R)",
                [
                    "None / Not Applicable",
                    "Modifier R (Category C: SpO2 <90%, RR ≥30, need supplemental O2)",
                    "Modifier R (Category D: >6L NC or NRB mask)",
                    "Modifier R (Category E: Hypoxemic or ventilatory failure)"
                ],
                key="sel_pe_resp_mod_2026"
            )

        p_stroke_pri = st.checkbox("Acute Stroke", key="chk_p_stroke_pri")
        stroke_type = ""
        stroke_subtype = ""
        nihss_score = ""
        if p_stroke_pri:
            stroke_type = st.selectbox("Stroke Classification", ["Ischemic", "Hemorrhagic"], key="sel_stroke_type_pri")
            if stroke_type == "Ischemic":
                stroke_subtype = st.selectbox("Ischemic Subtype (Oxford / BAMFORD)", ["LACI (Lacunar Infarct)", "PACI (Partial Anterior Circulation Infarct)", "TACI (Total Anterior Circulation Infarct)", "POCI (Posterior Circulation Infarct)"], key="sel_stroke_ischemic_sub")
            else:
                stroke_subtype = st.text_input("Hemorrhagic Stroke Details", value="", key="txt_stroke_hem_detail")
            nihss_score = st.text_input("NIHSS Score / Severity at Presentation", value="", key="txt_nihss_score")

        p_seizure = st.checkbox("Seizures / Status Epilepticus", key="chk_p_seizure")
        seizure_type = ""
        seizure_detail = ""
        if p_seizure:
            seizure_type = st.selectbox("Seizure Type", ["Generalized Tonic-Clonic (GTC)", "Focal Seizure", "Status Epilepticus", "Absence / Myoclonic", "Provoked", "New Onset / Unclassified"], key="sel_seizure_type")
            seizure_detail = st.text_input("Seizure Details / Meds", value="", key="txt_seizure_detail")

        other_primary = st.text_area("Others (Primary Diagnoses)", value="", key="txt_other_primary")

    st.subheader("Secondary Problems")
    col_s1, col_s2 = st.columns(2)
    with col_s1:
        s_aki = st.checkbox("Acute Kidney Injury (AKI)", key="chk_s_aki")
        aki_cause = ""
        if s_aki:
            aki_cause = st.text_input("AKI Etiology", value="", key="txt_aki_cause")
            
        s_ards = st.checkbox("Acute Respiratory Distress Syndrome (ARDS)", key="chk_s_ards")
        ards_severity = ""
        if s_ards:
            ards_severity = st.selectbox("ARDS Severity", ["Mild", "Moderate", "Severe"], key="sel_ards_sev")

        s_rv_dys = st.checkbox("Right Ventricular Dysfunction / Failure", key="chk_s_rv_dys")

    with col_s2:
        s_arrhythmia = st.checkbox("Cardiac Arrhythmia", key="chk_s_arrhythmia")
        arrhythmia_detail = ""
        if s_arrhythmia:
            arrhythmia_detail = st.text_input("Arrhythmia type", value="", key="txt_arrhythmia_detail")
            
        s_stroke = st.checkbox("Stroke (Ischemic/Hemorrhagic)", key="chk_s_stroke")
        s_stroke_detail = ""
        if s_stroke:
            s_stroke_detail = st.text_input("Stroke details", value="", key="txt_s_stroke_detail")

        s_pe_sec = st.checkbox("Pulmonary Embolism", key="chk_s_pe_sec")
        s_pe_detail = ""
        if s_pe_sec:
            s_pe_detail = st.text_input("Pulmonary Embolism details", value="", key="txt_s_pe_detail")

    other_secondary = st.text_area("Additional Problems", value="", key="txt_other_secondary")

    st.subheader("Comorbidities")
    col_c1, col_c2 = st.columns(2)
    with col_c1:
        # Heart Failure (4-Stage Classification)
        c_hf = st.checkbox("Heart Failure", key="chk_c_hf")
        hf_stage = ""
        hf_subtype = ""
        hf_detail = ""
        if c_hf:
            c_h1, c_h2 = st.columns([1.2, 1])
            with c_h1:
                hf_stage = st.selectbox("HF Classification / Stage", ["At Risk HF", "Pre-HF", "Symptomatic HF", "Advanced HF"], key="sel_hf_stage")
                if hf_stage in ["Symptomatic HF", "Advanced HF"]:
                    hf_subtype = st.selectbox("EF Subtype", ["HFrEF (LVEF < 50%)", "HFpEF (LVEF > 50%)"], key="sel_hf_subtype")
            with c_h2:
                if hf_stage == "At Risk HF":
                    hf_detail = st.text_input("Risk Factors / Notes", value="", key="txt_hf_detail_atrisk", placeholder="e.g. HTN, DM, ASCVD risk")
                elif hf_stage == "Pre-HF":
                    hf_detail = st.text_input("Echo / Structural / Biomarker Findings", value="", key="txt_hf_detail_pre", placeholder="e.g. LVH, Elevated NT-proBNP")
                elif hf_stage == "Symptomatic HF":
                    hf_detail = st.text_input("LVEF %, NYHA Class & Echo Details", value="", key="txt_hf_detail_symp", placeholder="e.g. LVEF 35%, NYHA Class III, Ischemic CM")
                elif hf_stage == "Advanced HF":
                    hf_detail = st.text_input("LVEF %, Inotrope / Advanced HF Details", value="", key="txt_hf_detail_adv", placeholder="e.g. LVEF 25%, Recurrent admissions, Inotrope dependent")

        # Split CKD vs Advanced CKD / ESRF
        c_ckd_early = st.checkbox("Chronic Kidney Disease (CKD Stage 1–4)", key="chk_c_ckd_early")
        ckd_stage_sel = ""
        ckd_baseline = ""
        if c_ckd_early:
            c_ck1, c_ck2 = st.columns([1.2, 1])
            with c_ck1:
                ckd_stage_sel = st.selectbox("CKD Stage", ["Stage 1 (eGFR ≥90)", "Stage 2 (eGFR 60–89)", "Stage 3a (eGFR 45–59)", "Stage 3b (eGFR 30–44)", "Stage 4 (Severe, eGFR 15–29)"], key="sel_ckd_stage_early")
            with c_ck2:
                ckd_baseline = st.text_input("Baseline Creatinine (umol/L) & Etiology", value="", key="txt_ckd_baseline", placeholder="e.g. Baseline Cr 160 umol/L, DKD")

        c_esrf = st.checkbox("Advanced CKD / ESRF (Stage 5 / Dialysis-Dependent)", key="chk_c_esrf")
        esrf_cat = ""
        esrf_detail = ""
        if c_esrf:
            c_es1, c_es2 = st.columns([1.2, 1])
            with c_es1:
                esrf_cat = st.selectbox("Dialysis / Stage 5 Status", ["Stage 5 Non-Dialysis (eGFR <15)", "ESRF on Regular Hemodialysis (HD)", "ESRF on Peritoneal Dialysis (CAPD/APD)", "ESRF Conservative / Pre-dialysis"], key="sel_esrf_cat")
            with c_es2:
                esrf_detail = st.text_input("Baseline Creatinine, Schedule & Access", value="", key="txt_esrf_detail", placeholder="e.g. HD Mon/Wed/Fri, Right Arm AVF")

        c_cad = st.checkbox("Coronary Artery Disease", key="chk_c_cad")
        cad_detail = ""
        if c_cad:
            cad_detail = st.text_input("ASCVD Risk Score", value="", key="txt_cad_detail")

    with col_c2:
        c_dm = st.checkbox("Diabetes Mellitus", key="chk_c_dm")
        dm_detail = ""
        if c_dm:
            dm_detail = st.text_input("HbA1c % & Target Organ Damage", value="", key="txt_dm_detail")

        c_htn = st.checkbox("Hypertension", key="chk_c_htn")

    other_comorb = st.text_area("Other Comorbidities", value="", key="txt_other_comorb")

    st.subheader("Functional Status & Functional Capacity")
    col_f1, col_f2 = st.columns(2)
    with col_f1:
        frailty_selected = st.multiselect(
            "Frailty / Baseline Mobility Status (Select all that apply)",
            ["Independent", "Partially dependent", "Homebound", "Wheelchair-bound", "Fully bedridden"],
            key="mult_frailty"
        )

    with col_f2:
        nyha_mets = st.selectbox(
            "Functional Capacity",
            [
                "Not Specified",
                "NYHA Class I (No limitation / > 4 METS)",
                "NYHA Class II (Slight limitation / ~4 METS)",
                "NYHA Class III (Marked limitation / < 4 METS)",
                "NYHA Class IV (Severe limitation / Symptoms at rest / < 2 METS)"
            ],
            key="sel_nyha_mets"
        )
        func_notes = st.text_input("Remarks", value="", key="txt_func_notes")

with tab3:
    st.header("3. Main Presentation & Initial Acute Interventions")
    
    st.subheader("Main Presentation & Associated Symptoms/Signs")
    presentation = st.text_area("Main Presentation & Associated Symptoms/Signs", value="", key="txt_presentation", height=120, placeholder="e.g. 68yo male presented with severe shortness of breath, fever x 3 days, cough with rusty sputum...")
        
    st.markdown("#### 🚑 Initial Acute Interventions (ED / Admission)")
    col_int1, col_int2 = st.columns(2)
    with col_int1:
        int_o2 = st.text_input("Oxygen Therapy", value="", key="txt_int_o2")
        int_o2_remarks = st.text_input("Oxygen Therapy Remarks", value="", key="txt_int_o2_remarks", placeholder="e.g. Started on HFNC 60L 0.6 in ED, weaned to RA in ward")
        int_fluid = st.text_input("Fluid Bolus & Maintenance", value="", key="txt_int_fluid")
        int_fluid_remarks = st.text_input("Fluid Bolus & Maintenance Remarks", value="", key="txt_int_fluid_remarks", placeholder="e.g. 500ml Normal Saline bolus + 500ml maintenance in ED")
        int_inotropes = st.text_input("Inotropes / Vasopressors", value="", key="txt_int_inotropes")
        int_inotropes_acute_remarks = st.text_input("Inotropes / Vasopressors Remarks", value="", key="txt_int_inotropes_acute_remarks", placeholder="e.g. Noradrenaline initiated in ED, stopped on Day 1")

    with col_int2:
        st.markdown("**Bedside Scan (POCUS)**")
        ed_pocus_by = st.selectbox("Performed By", ["ED Team", "Medical Team (in ED)", "Primary Care / Klinik Kesihatan", "ED & Med Team Joint", "Others"], key="sel_ed_pocus_by")
        txt_ed_pocus_by_custom = st.text_input("Specify Performer Name/Team (Optional)", value="", key="txt_ed_pocus_by_custom")
        ed_pocus_performer = txt_ed_pocus_by_custom if txt_ed_pocus_by_custom else ed_pocus_by
        
        ed_scan_findings = st.text_area("Scan Findings", value="", key="txt_ed_scan_findings", placeholder="e.g. Bilateral B-lines at lung bases, IVC 2.1cm non-collapsible, no pericardial effusion")

with tab4:
    st.header("4. Ward Clinical Progress, Bedside Haemodynamics & Daily Round Notes")
    
    # --- Section A: Bedside Critical Care & Haemodynamic Calculators ---
    st.subheader("🏥 Bedside Critical Care & Haemodynamic Calculators")
    st.caption("⚡ Auto-calculates MAP, Target MAP status, Shock Index, P/F Ratio, S/F Ratio, A-a Gradient, ROX Index, Cockcroft-Gault CrCl, and 2021 CKD-EPI eGFR in real-time!")

    c_cc1, c_cc2, c_cc3 = st.columns(3)
    with c_cc1:
        rev_physician = st.text_input("Reviewing Physician", value="Dr Carmen Koay Gaik Bee", key="txt_rev_physician")
        pt_weight_kg = st.number_input("Patient Weight (kg)", min_value=10.0, max_value=250.0, value=60.0, step=0.5, key="num_pt_weight_kg")
        crt_sec = st.number_input("Capillary Refill Time (CRT sec)", min_value=0.0, max_value=20.0, value=2.0, step=0.1, key="num_crt_sec")
        periphery_status = st.selectbox("Periphery", ["Warm", "Cold", "Mottled"], key="sel_periphery_status")

    with c_cc2:
        sel_gcs_loc = st.selectbox("Level of Consciousness", ["Active / Alert", "Lethargy", "Stupor", "Agitated", "Drowsy", "Unresponsive"], key="sel_gcs_loc")
        num_gcs_score = st.number_input("GCS Score (3–15)", min_value=3, max_value=15, value=15, step=1, key="num_gcs_score")
        hr_bpm = st.number_input("Heart Rate (bpm)", min_value=0, max_value=300, value=90, key="num_hr_bpm")
        rr_min = st.number_input("Respiratory Rate (/min)", min_value=0, max_value=80, value=18, key="num_rr_min")
        sbp_mmHg = st.number_input("Systolic BP (mmHg)", min_value=0, max_value=300, value=120, key="num_sbp_mmHg")
        dbp_mmHg = st.number_input("Diastolic BP (mmHg)", min_value=0, max_value=200, value=80, key="num_dbp_mmHg")

    with c_cc3:
        target_map = st.number_input("Target MAP (mmHg)", min_value=40.0, max_value=120.0, value=65.0, step=5.0, key="num_target_map")
        spo2_pct = st.number_input("SpO2 (%)", min_value=0, max_value=100, value=98, key="num_spo2_pct")
        fio2_pct = st.number_input("FiO2 (%)", min_value=21, max_value=100, value=21, key="num_fio2_pct")
        pao2_mmHg = st.number_input("PaO2 (mmHg) [from ABG]", min_value=0.0, max_value=500.0, value=80.0, step=1.0, key="num_pao2_mmHg")
        paco2_mmHg = st.number_input("PaCO2 (mmHg) [from ABG]", min_value=0.0, max_value=200.0, value=40.0, step=1.0, key="num_paco2_mmHg")
        serum_lactate = st.number_input("Serum Lactate (mmol/L)", min_value=0.0, max_value=30.0, value=1.2, step=0.1, key="num_serum_lactate")

    # Auto-Calculations
    calc_map = round(dbp_mmHg + (sbp_mmHg - dbp_mmHg) / 3.0, 1) if sbp_mmHg > 0 else 0.0
    calc_shock_index = round(hr_bpm / sbp_mmHg, 2) if sbp_mmHg > 0 else 0.0
    calc_sf_ratio = round((spo2_pct / fio2_pct) * 100.0, 1) if fio2_pct > 0 else 0.0
    calc_pf_ratio = round(pao2_mmHg / (fio2_pct / 100.0), 1) if fio2_pct > 0 else 0.0
    calc_rox_index = round((spo2_pct / fio2_pct) / (rr_min if rr_min > 0 else 1.0), 2) if fio2_pct > 0 else 0.0
    
    # A-a Gradient = (FiO2 * (Patm - PH2O) - PaCO2/0.8) - PaO2
    pA_O2 = (fio2_pct / 100.0) * (760.0 - 47.0) - (paco2_mmHg / 0.8)
    calc_aa_gradient = round(pA_O2 - pao2_mmHg, 1)

    pt_age_val = 65
    try:
        pt_age_str = st.session_state.get('age_sex', '65')
        age_match = re.search(r'\d+', str(pt_age_str))
        if age_match:
            pt_age_val = int(age_match.group(0))
    except Exception:
        pt_age_val = 65

    scr_val_umol = 100.0
    try:
        scr_val_umol = float(st.session_state.get('sel_creat_d5', 100) or 100)
    except Exception:
        scr_val_umol = 100.0

    is_female = 'f' in str(st.session_state.get('age_sex', '')).lower() or 'female' in str(st.session_state.get('age_sex', '')).lower()
    
    # Cockcroft-Gault CrCl
    calc_crcl = round(((140 - pt_age_val) * pt_weight_kg) / (0.814 * scr_val_umol) * (0.85 if is_female else 1.0), 1) if scr_val_umol > 0 else 0.0
    
    # 2021 CKD-EPI eGFR Formula (Race-Free)
    scr_mg_dl = scr_val_umol / 88.4
    if is_female:
        kappa = 0.7; alpha = -0.241; gender_mult = 1.012
    else:
        kappa = 0.9; alpha = -0.302; gender_mult = 1.0
        
    min_scr = min(scr_mg_dl / kappa, 1.0)
    max_scr = max(scr_mg_dl / kappa, 1.0)
    calc_egfr_ckdepi = round(142 * (min_scr ** alpha) * (max_scr ** -1.200) * (0.9938 ** pt_age_val) * gender_mult, 1)

    st.markdown("##### 📊 Live Auto-Calculated Haemodynamic & Critical Care Parameters")
    m_col1, m_col2, m_col3, m_col4, m_col5, m_col6 = st.columns(6)
    with m_col1:
        st.metric("Calculated MAP", f"{calc_map} mmHg", delta=f"Target ≥ {target_map}" if calc_map >= target_map else f"Below Target ({target_map})", delta_color="normal" if calc_map >= target_map else "inverse")
    with m_col2:
        st.metric("Shock Index", f"{calc_shock_index}", delta="Normal (<0.7)" if calc_shock_index < 0.7 else "Elevated Shock", delta_color="normal" if calc_shock_index < 0.7 else "inverse")
    with m_col3:
        st.metric("P/F Ratio", f"{calc_pf_ratio}", delta="≥ 300 Normal" if calc_pf_ratio >= 300 else ("200-300 Mild ARDS" if calc_pf_ratio >= 200 else "< 200 ARDS"), delta_color="normal" if calc_pf_ratio >= 300 else "inverse")
    with m_col4:
        st.metric("A-a Gradient", f"{calc_aa_gradient} mmHg", delta="< 15 Normal" if calc_aa_gradient <= 15 else "> 15 Elevated", delta_color="normal" if calc_aa_gradient <= 15 else "inverse")
    with m_col5:
        st.metric("Cockcroft CrCl", f"{calc_crcl} mL/min", delta="Normal (≥60)" if calc_crcl >= 60 else "Renal Impairment", delta_color="normal" if calc_crcl >= 60 else "inverse")
    with m_col6:
        st.metric("CKD-EPI eGFR", f"{calc_egfr_ckdepi} mL/min", delta="Normal (≥60)" if calc_egfr_ckdepi >= 60 else "CKD Impairment", delta_color="normal" if calc_egfr_ckdepi >= 60 else "inverse")

    st.markdown("---")

    # --- Section B: Ward Oxygenation & Protocols ---
    st.subheader("Ward Clinical Progress & Oxygenation Monitoring")
    col_prog1, col_prog2 = st.columns(2)
    with col_prog1:
        max_o2_modality = st.selectbox("Highest Oxygenation Modality in Ward", ["Room Air", "Nasal Cannula", "Venturi Mask (VM)", "High Flow Mask (HFM)", "HFNC", "CPAP / BiPAP", "Invasive Mechanical Ventilation"], key="sel_max_o2")
        max_fio2 = st.text_input("Highest FiO2 % in Ward", value="", key="txt_max_fio2")
        o2_duration = st.text_input("Duration of Oxygen Therapy (HFNC/NIV/VM)", value="", key="txt_o2_duration")

    with col_prog2:
        o2_conc_dis = st.selectbox("Need Temporary Oxygen Concentrator at Discharge?", ["No", "Yes"], key="sel_o2_conc")
        o2_conc_duration = ""
        if o2_conc_dis == "Yes":
            o2_conc_duration = st.text_input("If Yes, Duration Needed", value="", key="txt_o2_conc_dur")

    st.subheader("Standard Ward Care (To be Individualised)")
    col_so1, col_so2 = st.columns(2)
    with col_so1:
        txt_so_fluid_balance_aim = st.text_input("Fluid Balance Aim", value="Target neutral balance", key="txt_so_fluid_balance_aim")
        chk_so_salt = st.checkbox("Low Salt / Cardiac Diet Protocol", value=True, key="chk_so_salt")
        chk_so_dm_diet = st.checkbox("Diabetic (DM) Diet Protocol", value=False, key="chk_so_dm_diet")
        chk_so_cbg = st.checkbox("DXT / Reflo Monitoring Protocol", value=True, key="chk_so_cbg")
        txt_so_dxt_target = st.text_input("DXT Target Range", value="4 - 10 mmol/L", key="txt_so_dxt_target")
    with col_so2:
        chk_so_vte = st.checkbox("DVT Prophylaxis Order", value=True, key="chk_so_vte")
        so_vte_detail = st.selectbox("VTE Prophylaxis Type", ["Subcutaneous Clexane 40mg OD", "Subcutaneous Heparin 5000u BD", "TED Stockings / Pneumatic Compression", "Contraindicated / Withheld"], key="sel_so_vte_detail")
        chk_so_cardiac_mon = st.checkbox("Continuous Cardiac Telemetry Monitoring", value=False, key="chk_so_cardiac_mon")
        chk_so_io = st.checkbox("Strict Input / Output (I/O) Charting", value=True, key="chk_so_io")
        chk_so_weight = st.checkbox("Daily Weight Monitoring", value=True, key="chk_so_weight")
        chk_so_fluid_res = st.checkbox("Fluid Restriction Order", value=False, key="chk_so_fluid_res")
        so_fluid_res_amount = st.text_input("Fluid Restriction Limit", value="1.5L / 24 hours", key="txt_so_fluid_res_amount")
    so_notes = st.text_area("Additional Ward Nursing Orders / Remarks", value="", key="txt_so_notes")

    st.markdown("---")

    # --- Section C: POCUS Assessment & VExUS Venous Congestion Grade ---
    st.subheader("🩺 POCUS Assessment & VExUS Venous Congestion Grade")
    st.caption("⚡ Order: POCUS Lung ➔ POCUS Cardiac ➔ POCUS Vessels & IVC ➔ VExUS Grade ➔ VTI Dynamics (Placed after all POCUS!)")

    col_p1, col_p2, col_p3 = st.columns(3)
    with col_p1:
        pocus_lung = st.text_input("1. POCUS Lung (e.g. B-lines, pleural effusion, lung sliding)", value="", key="txt_pocus_lung")
        num_lus_score = st.number_input("12-Zone Lung Ultrasound Score (LUS 0–36)", min_value=0, max_value=36, value=0, step=1, key="num_lus_score")
    with col_p2:
        pocus_heart = st.text_input("2. POCUS Cardiac (EF, RV strain, pericardial fluid)", value="", key="txt_pocus_heart")
    with col_p3:
        pocus_vessels = st.text_input("3. POCUS Vessels & IVC", value="", key="txt_pocus_vessels")
        col_i1, col_i2 = st.columns(2)
        with col_i1:
            num_ivc_diam = st.number_input("IVC Diameter (cm)", min_value=0.0, max_value=5.0, value=1.8, step=0.1, key="num_ivc_diam")
        with col_i2:
            sel_ivc_coll = st.selectbox("IVC Collapsibility", [">50% Collapsible (Normal)", "<50% Collapsible (Plethoric)", "Plump / Non-collapsible", "Fixed / Distended"], key="sel_ivc_coll")

    col_vx1, col_vx2 = st.columns(2)
    with col_vx1:
        sel_vexus_grade = st.selectbox("4. VExUS Overall Venous Congestion Grade", ["None / Normal (Grade 0)", "Mild Venous Congestion (Grade 1)", "Moderate Venous Congestion (Grade 2)", "Severe Venous Congestion (Grade 3)"], key="sel_vexus_grade")
    with col_vx2:
        txt_vexus_notes = st.text_input("VExUS Waveform Details (Hepatic S<D/Reversed, Portal Pulsatility ≥50%, Intrarenal Biphasic/Monomorphic)", value="", key="txt_vexus_notes", placeholder="e.g. Hepatic S<D, Portal Pulsatility 45%, Intrarenal continuous")

    st.markdown("##### ⚡ VTI & Hemodynamic Dynamics (Post-PLR / Fluid Challenge)")
    st.caption("Order: Placed directly after all POCUS assessments above.")

    col_vt1, col_vt2, col_vt3 = st.columns(3)
    with col_vt1:
        vti_pre = st.number_input("VTI Pre-PLR / Challenge (cm)", min_value=0.0, max_value=50.0, value=18.0, step=0.5, key="num_vti_pre")
        sv_pre = st.number_input("Stroke Volume Pre (mL)", min_value=0.0, max_value=200.0, value=60.0, step=1.0, key="num_sv_pre")
        co_pre = st.number_input("Cardiac Output Pre (L/min)", min_value=0.0, max_value=20.0, value=5.4, step=0.1, key="num_co_pre")
    with col_vt2:
        vti_post = st.number_input("VTI Post-PLR / Challenge (cm)", min_value=0.0, max_value=50.0, value=21.0, step=0.5, key="num_vti_post")
        sv_post = st.number_input("Stroke Volume Post (mL)", min_value=0.0, max_value=200.0, value=70.0, step=1.0, key="num_sv_post")
        co_post = st.number_input("Cardiac Output Post (L/min)", min_value=0.0, max_value=20.0, value=6.3, step=0.1, key="num_co_post")

    calc_vti_change_pct = round(((vti_post - vti_pre) / vti_pre) * 100.0, 1) if vti_pre > 0 else 0.0
    calc_sv_change_pct = round(((sv_post - sv_pre) / sv_pre) * 100.0, 1) if sv_pre > 0 else 0.0
    calc_co_change_pct = round(((co_post - co_pre) / co_pre) * 100.0, 1) if co_pre > 0 else 0.0

    with col_vt3:
        st.metric("Δ VTI % Post-PLR", f"{calc_vti_change_pct}%", delta="Fluid Responsive (>10-15%)" if calc_vti_change_pct >= 10.0 else "Non-Responsive (<10%)", delta_color="normal" if calc_vti_change_pct >= 10.0 else "inverse")
        st.caption(f"Δ SV: {calc_sv_change_pct}% | Δ CO: {calc_co_change_pct}% post-PLR")
        sel_plr_comment = st.selectbox("Fluid Responsiveness / Tolerance Comment", ["Fluid Responsive (ΔVTI > 10–15%)", "Fluid Tolerant (No congestion, ΔVTI < 10%)", "Fluid Refractory / Overloaded (Congestion / ΔVTI < 10%)", "Equivocal / Borderline"], key="sel_plr_comment")

    st.markdown("---")

    # --- Section D: Bedside Investigations & Diagnostic Trends ---
    st.subheader("🧪 Bedside Investigations & Diagnostic Trends")
    col_ix1, col_ix2, col_ix3 = st.columns(3)
    with col_ix1:
        ecg_findings = st.text_area("ECG Findings", value="", key="txt_ecg")
        cxr_findings = st.text_area("CXR Findings", value="", key="txt_cxr")
    with col_ix2:
        dxt_val = st.text_input("DXT / Capillary Blood Glucose (mmol/L)", value="", key="txt_dxt", placeholder="e.g. 8.5 mmol/L")
        ketone_val = st.text_input("Blood Ketone (mmol/L)", value="", key="txt_ketone", placeholder="e.g. 0.3 mmol/L")
        fluid_target_val = st.text_input("Fluid Balance Target", value="", key="txt_fluid_target", placeholder="e.g. Target -500 ml/24h, neutral balance")
    with col_ix3:
        ivd_val = st.text_input("IVD / Intravenous Drip & Fluids Administered", value="", key="txt_ivd", placeholder="e.g. NS 500ml over 8h, Plasmalyte maintenance")
        other_ix = st.text_area("Other Imaging / Diagnostics (CT / Echo / MRI / Ultrasound)", value="", key="txt_other_ix")

    st.subheader("Inpatient Procedures")
    col_pr1, col_pr2 = st.columns(2)
    with col_pr1:
        proc_pleural = st.checkbox("Pleural Aspiration / Chest Tube Drainage", key="chk_proc_pleural")
        proc_pleural_detail = ""
        if proc_pleural: proc_pleural_detail = st.text_input("Pleural Tap Details / Fluid Result", key="txt_proc_pleural_detail", placeholder="e.g. 1000ml exudative pleural fluid drained, culture negative")

        proc_ascitic = st.checkbox("Ascitic Tap / Paracentesis", key="chk_proc_ascitic")
        proc_ascitic_detail = ""
        if proc_ascitic: proc_ascitic_detail = st.text_input("Ascitic Fluid Details / SAAG Result", key="txt_proc_ascitic_detail", placeholder="e.g. SAAG > 1.1 g/dL, PMN < 250/uL")

        proc_lumbar = st.checkbox("Lumbar Puncture (LP)", key="chk_proc_lumbar")
        proc_lumbar_detail = ""
        if proc_lumbar: proc_lumbar_detail = st.text_input("CSF Analysis Results", key="txt_proc_lumbar_detail", placeholder="e.g. Clear CSF, protein normal, WBC <5")

    with col_pr2:
        proc_cvl = st.checkbox("Central Venous Line (CVL) / PICC Insertion", key="chk_proc_cvl")
        proc_cvl_detail = ""
        if proc_cvl: proc_cvl_detail = st.text_input("Line Site & Date", key="txt_proc_cvl_detail", placeholder="e.g. Right Internal Jugular CVL inserted 12/10/2026")

        proc_hd_cath = st.checkbox("Acute Dialysis Catheter (Femoral / IJ Vas cath/Permcath)", key="chk_proc_hd_cath")
        proc_hd_detail = ""
        if proc_hd_cath: proc_hd_detail = st.text_input("Dialysis Catheter Details", key="txt_proc_hd_detail", placeholder="e.g. Right Femoral HD catheter inserted")

        proc_others_chk = st.checkbox("Other Bedside Procedure", key="chk_proc_others")
        proc_others_detail = ""
        if proc_others_chk: proc_others_detail = st.text_input("Specify Procedure & Outcome", key="txt_proc_others_detail")

    st.markdown("**Acute Renal Replacement Therapy (RRT) / Dialysis in Ward**")
    col_d1, col_d2 = st.columns(2)
    with col_d1:
        dialysis_needed = st.selectbox("Required Acute Dialysis / RRT in Ward?", ["No", "Yes"], key="sel_dialysis_needed")
        dialysis_mode = ""
        if dialysis_needed == "Yes":
            dialysis_mode = st.selectbox("RRT Modality", ["Intermittent Hemodialysis (IHD)", "Sustained Low-Efficiency Dialysis (SLED)", "Continuous Renal Replacement Therapy (CRRT)", "Peritoneal Dialysis (PD)"], key="sel_dialysis_mode")
    with col_d2:
        dialysis_date = ""; renal_recovery = ""
        if dialysis_needed == "Yes":
            dialysis_date = st.text_input("Dialysis Dates / Sessions", key="txt_dialysis_date", placeholder="e.g. 2 sessions on 14/10 and 16/10")
            renal_recovery = st.selectbox("Renal Status at Discharge", ["Renal Recovery (Off Dialysis)", "Dialysis Dependent at Discharge", "KIV Outpatient HD Review"], key="sel_renal_recovery")

    st.subheader("Resuscitation Status & Ceiling of Care Directive")
    col_res1, col_res2 = st.columns(2)
    with col_res1:
        Advance_directive = st.selectbox("Any Advanced Directive/Patient Expressed Wish", ["No", "Yes"], key="advance_directive")
        resus_code_selected = st.multiselect("Resuscitation Code (Select all that apply)", ["Full Code", "Do Not Attempt Resuscitation (DNAR)", "No Invasive Ventilation / IMV", "No Inotropes", "No Dialysis", "Ward-Bound Care Only"], default=["Full Code"], key="sel_resus_status")
        ceiling_str = ", ".join(resus_code_selected) if resus_code_selected else "Ward Bound Care"
    with col_res2:
        resus_discussion = st.text_area("Resuscitation / Ceiling of Care Discussion Notes", value="", key="txt_resus_discussion", placeholder="e.g. Discussed with family on 14/10/2026 regarding prognosis. Agreed for ward-bound ceiling of care, DNAR in event of cardiac arrest.")
        resus_notes = resus_discussion

    st.markdown("---")

    # --- Section E: Inpatient Medications & Treatment Administered ---
    st.subheader("💊 Inpatient Medications & Treatment Administered")

    # PLACED AT THE VERY TOP OF INPATIENT MEDS!
    st.markdown("#### 🚑 Inotropic & Vasopressor Support Administered in Ward (TOP OF MEDS)")
    inotropes_ward = st.multiselect("Inotropes / Vasopressors Required in Ward", ["IV Noradrenaline", "IV Dobutamine", "IV Vasopressin", "IV Adrenaline", "IV Dopamine", "IV Milrinone", "IV Isoprenaline"], key="mult_inotropes_ward")
    c_ino1, c_ino2 = st.columns(2)
    with c_ino1:
        ino_start_dt = st.date_input("Inotropes Start Date", value=None, format="DD/MM/YYYY", key="txt_inotropes_s_dt")
    with c_ino2:
        ino_off_dt = st.date_input("Inotropes Off Date", value=None, format="DD/MM/YYYY", key="txt_inotropes_off_dt")
    inotropes_remarks = st.text_input("Ward Inotropes / Vasopressors Remarks (Max Dose & Duration)", value="", key="txt_inotropes_remarks", placeholder="e.g. Max Noradrenaline 0.2 mcg/kg/min, weaned off")

    with st.expander("💡 Inotrope & Vasopressor Dosage Guidelines Reference", expanded=False):
        st.markdown("""
        * **Noradrenaline**: Initial 0.05–0.1 mcg/kg/min (Titrate max 1.0 mcg/kg/min).
        * **Dobutamine**: Initial 2.5–5 mcg/kg/min (Titrate 5–20 mcg/kg/min for inotropic support).
        * **Dopamine**: Renal 1–3 mcg/kg/min | Inotropic 5–10 mcg/kg/min | Vasopressor >10 mcg/kg/min.
        * **Vasopressin**: Fixed 0.01–0.03 units/min (Second-line for septic shock).
        * **Adrenaline**: 0.05–0.5 mcg/kg/min (Anaphylaxis / Refractory shock).
        """)

    st.markdown("---")

    # Antibiotic Renal Dosing Calculator Panel
    st.markdown("#### 💉 Interactive Antibiotic Renal Dosing Calculator")
    st.caption(f"⚡ Uses patient's live calculated Cockcroft CrCl ({calc_crcl} mL/min) and CKD-EPI eGFR ({calc_egfr_ckdepi} mL/min/1.73m²) to suggest adjusted renal dosing!")

    c_abx1, c_abx2 = st.columns(2)
    with c_abx1:
        sel_abx_drug = st.selectbox("Select Inpatient Antibiotic to Check Renal Dosing", ["IV Tazosin (Piperacillin/Tazobactam)", "IV Augmentin (Co-amoxiclav)", "IV Meropenem", "IV Cefepime", "IV Ceftriaxone (Rocephin)", "IV / Oral Unasyn (Ampicillin/Sulbactam)", "IV Vancomycin", "IV / Oral Ciprofloxacin", "IV / Oral Levofloxacin", "IV Ceftazidime (Fortum)", "IV Acyclovir"], key="sel_abx_calc_drug")
    with c_abx2:
        abx_info = _get_antibiotic_renal_dosing(sel_abx_drug, calc_crcl)
        st.info(f"""
        **{sel_abx_drug} Renal Dosing Guide:**
        • **Patient Live CrCl:** {calc_crcl} mL/min (CKD-EPI eGFR: {calc_egfr_ckdepi} mL/min/1.73m²)
        • **Standard Normal Dose:** {abx_info['normal']}
        • **💡 Recommended Dose for CrCl {calc_crcl} mL/min:** **{abx_info['rec']}**
        • **Dialysis (HD) Dose:** {abx_info['hd']}
        • **Clinical Notes:** {abx_info['notes']}
        """)

    st.markdown("---")
    st.caption("⚡ Select inpatient medications administered. Configure Dose, Frequency, Date Start, and Date Complete to dynamically compile into summary outputs!")

    inmed_list = []
    
    st.markdown("#### 💉 Inpatient IV & Injectable Medications Checklist")
    ci_1, ci_2 = st.columns(2)
    
    with ci_1:
        # 1. IV Unasyn
        chk_unasyn = st.checkbox("IV Unasyn (Ampicillin/Sulbactam)", key="chk_in_unasyn")
        if chk_unasyn:
            c_d, c_f = st.columns(2)
            u_dose = c_d.selectbox("Dose", ["1.5g", "3g", "4.5g"], key="sel_in_unasyn_d")
            u_freq = c_f.selectbox("Freq", ["OD", "BD", "TDS", "QID", "4 hrly"], key="sel_in_unasyn_f")
            c_s, c_c = st.columns(2)
            u_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_unasyn_s")
            u_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_unasyn_c")
            u_start = u_s_dt.strftime("%d/%m/%Y") if u_s_dt else ""
            u_comp = u_c_dt.strftime("%d/%m/%Y") if u_c_dt else ""
            inmed_list.append(f"• IV Unasyn {u_dose} {u_freq} [Started: {u_start if u_start else 'N/A'} | Completed: {u_comp if u_comp else 'N/A'}]")

        # 2. IV Augmentin
        chk_aug = st.checkbox("IV Augmentin (Co-amoxiclav)", key="chk_in_aug")
        if chk_aug:
            c_d, c_f = st.columns(2)
            a_dose = c_d.selectbox("Dose", ["1.2g", "600mg"], key="sel_in_aug_d")
            a_freq = c_f.selectbox("Freq", ["TDS", "BD", "QID"], key="sel_in_aug_f")
            c_s, c_c = st.columns(2)
            a_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_aug_s")
            a_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_aug_c")
            a_start = a_s_dt.strftime("%d/%m/%Y") if a_s_dt else ""
            a_comp = a_c_dt.strftime("%d/%m/%Y") if a_c_dt else ""
            inmed_list.append(f"• IV Augmentin {a_dose} {a_freq} [Started: {a_start if a_start else 'N/A'} | Completed: {a_comp if a_comp else 'N/A'}]")

        # 3. IV Ceftriaxone
        chk_roce = st.checkbox("IV Ceftriaxone (Rocephin)", key="chk_in_roce")
        if chk_roce:
            c_d, c_f = st.columns(2)
            r_dose = c_d.selectbox("Dose", ["1g", "2g"], key="sel_in_roce_d")
            r_freq = c_f.selectbox("Freq", ["OD", "BD"], key="sel_in_roce_f")
            c_s, c_c = st.columns(2)
            r_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_roce_s")
            r_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_roce_c")
            r_start = r_s_dt.strftime("%d/%m/%Y") if r_s_dt else ""
            r_comp = r_c_dt.strftime("%d/%m/%Y") if r_c_dt else ""
            inmed_list.append(f"• IV Ceftriaxone {r_dose} {r_freq} [Started: {r_start if r_start else 'N/A'} | Completed: {r_comp if r_comp else 'N/A'}]")

        # 4. IV Tazosin
        chk_tazo = st.checkbox("IV Tazosin (Piperacillin/Tazobactam)", key="chk_in_tazo")
        if chk_tazo:
            c_d, c_f = st.columns(2)
            t_dose = c_d.selectbox("Dose", ["4.5g", "2.25g", "3.375g"], key="sel_in_tazo_d")
            t_freq = c_f.selectbox("Freq", ["TDS", "QID", "BD"], key="sel_in_tazo_f")
            c_s, c_c = st.columns(2)
            t_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_tazo_s")
            t_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_tazo_c")
            t_start = t_s_dt.strftime("%d/%m/%Y") if t_s_dt else ""
            t_comp = t_c_dt.strftime("%d/%m/%Y") if t_c_dt else ""
            inmed_list.append(f"• IV Tazosin {t_dose} {t_freq} [Started: {t_start if t_start else 'N/A'} | Completed: {t_comp if t_comp else 'N/A'}]")

        # 5. IV Cefepime
        chk_cefepime = st.checkbox("IV Cefepime", key="chk_in_cefepime")
        if chk_cefepime:
            c_d, c_f = st.columns(2)
            cp_dose = c_d.selectbox("Dose", ["1g", "2g"], key="sel_in_cefepime_d")
            cp_freq = c_f.selectbox("Freq", ["BD", "TDS", "OD"], key="sel_in_cefepime_f")
            c_s, c_c = st.columns(2)
            cp_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_cefepime_s")
            cp_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_cefepime_c")
            cp_start = cp_s_dt.strftime("%d/%m/%Y") if cp_s_dt else ""
            cp_comp = cp_c_dt.strftime("%d/%m/%Y") if cp_c_dt else ""
            inmed_list.append(f"• IV Cefepime {cp_dose} {cp_freq} [Started: {cp_start if cp_start else 'N/A'} | Completed: {cp_comp if cp_comp else 'N/A'}]")

    with ci_2:
        # 6. IV Meropenem
        chk_mero = st.checkbox("IV Meropenem", key="chk_in_mero")
        if chk_mero:
            c_d, c_f = st.columns(2)
            m_dose = c_d.selectbox("Dose", ["1g", "500mg", "2g"], key="sel_in_mero_d")
            m_freq = c_f.selectbox("Freq", ["TDS", "BD", "OD"], key="sel_in_mero_f")
            c_s, c_c = st.columns(2)
            m_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_mero_s")
            m_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_mero_c")
            m_start = m_s_dt.strftime("%d/%m/%Y") if m_s_dt else ""
            m_comp = m_c_dt.strftime("%d/%m/%Y") if m_c_dt else ""
            inmed_list.append(f"• IV Meropenem {m_dose} {m_freq} [Started: {m_start if m_start else 'N/A'} | Completed: {m_comp if m_comp else 'N/A'}]")

        # 7. IV Vancomycin
        chk_vanco = st.checkbox("IV Vancomycin", key="chk_in_vanco")
        if chk_vanco:
            c_d, c_f = st.columns(2)
            v_dose = c_d.selectbox("Dose", ["1g", "500mg", "1.25g", "1.5g"], key="sel_in_vanco_d")
            v_freq = c_f.selectbox("Freq", ["BD", "OD", "q12h", "q24h"], key="sel_in_vanco_f")
            c_s, c_c = st.columns(2)
            v_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_vanco_s")
            v_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_vanco_c")
            v_start = v_s_dt.strftime("%d/%m/%Y") if v_s_dt else ""
            v_comp = v_c_dt.strftime("%d/%m/%Y") if v_c_dt else ""
            inmed_list.append(f"• IV Vancomycin {v_dose} {v_freq} [Started: {v_start if v_start else 'N/A'} | Completed: {v_comp if v_comp else 'N/A'}]")

        # 8. IV Levofloxacin
        chk_levo = st.checkbox("IV Levofloxacin", key="chk_in_levo")
        if chk_levo:
            c_d, c_f = st.columns(2)
            l_dose = c_d.selectbox("Dose", ["500mg", "750mg"], key="sel_in_levo_d")
            l_freq = c_f.selectbox("Freq", ["OD", "BD"], key="sel_in_levo_f")
            c_s, c_c = st.columns(2)
            l_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_levo_s")
            l_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_levo_c")
            l_start = l_s_dt.strftime("%d/%m/%Y") if l_s_dt else ""
            l_comp = l_c_dt.strftime("%d/%m/%Y") if l_c_dt else ""
            inmed_list.append(f"• IV Levofloxacin {l_dose} {l_freq} [Started: {l_start if l_start else 'N/A'} | Completed: {l_comp if l_comp else 'N/A'}]")

        # 9. IV Azithromycin
        chk_azi = st.checkbox("IV Azithromycin", key="chk_in_azi")
        if chk_azi:
            c_d, c_f = st.columns(2)
            az_dose = c_d.selectbox("Dose", ["500mg"], key="sel_in_azi_d")
            az_freq = c_f.selectbox("Freq", ["OD"], key="sel_in_azi_f")
            c_s, c_c = st.columns(2)
            az_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_azi_s")
            az_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_azi_c")
            az_start = az_s_dt.strftime("%d/%m/%Y") if az_s_dt else ""
            az_comp = az_c_dt.strftime("%d/%m/%Y") if az_c_dt else ""
            inmed_list.append(f"• IV Azithromycin {az_dose} {az_freq} [Started: {az_start if az_start else 'N/A'} | Completed: {az_comp if az_comp else 'N/A'}]")

    st.markdown("#### 💊 Inpatient Oral Medications Administered Checklist")
    co_1, co_2 = st.columns(2)
    with co_1:
        # Oral Augmentin
        chk_o_aug = st.checkbox("Oral Augmentin (Co-amoxiclav)", key="chk_in_o_aug")
        if chk_o_aug:
            c_d, c_f = st.columns(2)
            o_aug_d = c_d.selectbox("Dose", ["625mg", "1g", "375mg"], key="sel_in_o_aug_d")
            o_aug_f = c_f.selectbox("Freq", ["BD", "TDS"], key="sel_in_o_aug_f")
            c_s, c_c = st.columns(2)
            o_aug_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_aug_s")
            o_aug_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_aug_c")
            st_str = o_aug_s_dt.strftime("%d/%m/%Y") if o_aug_s_dt else ""
            cp_str = o_aug_c_dt.strftime("%d/%m/%Y") if o_aug_c_dt else ""
            inmed_list.append(f"• Oral Augmentin {o_aug_d} {o_aug_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

    with co_2:
        # Oral Prednisolone
        chk_o_pred = st.checkbox("Oral Prednisolone", key="chk_in_o_pred")
        if chk_o_pred:
            c_d, c_f = st.columns(2)
            o_pred_d = c_d.selectbox("Dose", ["30mg", "40mg", "20mg", "10mg", "5mg"], key="sel_in_o_pred_d")
            o_pred_f = c_f.selectbox("Freq", ["OD"], key="sel_in_o_pred_f")
            c_s, c_c = st.columns(2)
            o_pred_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_pred_s")
            o_pred_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_pred_c")
            st_str = o_pred_s_dt.strftime("%d/%m/%Y") if o_pred_s_dt else ""
            cp_str = o_pred_c_dt.strftime("%d/%m/%Y") if o_pred_c_dt else ""
            inmed_list.append(f"• Oral Prednisolone {o_pred_d} {o_pred_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

    inmed_custom = st.text_area("Other Inpatient Medications / Infusions Administered", value="", key="txt_inmed_custom", placeholder="e.g. IV Magnesium Sulfate 2g STAT, IV Potassium Chloride 40 mmol infusion, VRIII Insulin")

    st.markdown("---")

    # --- Section F: Daily Ward Round Progression Notes & Dynamic Reviews ---
    st.subheader("📅 Daily Ward Round Progression & Management Plan")
    st.caption("⚡ Record daily ward round notes with individual dates. Download individual daily notes below OR compile them collectively into the final summary!")

    def _render_day_block(day_label, date_key, text_key, prefix_key):
        dt_val = st.date_input(f"{day_label} Date", value=None, format="DD/MM/YYYY", key=date_key)
        date_str = dt_val.strftime("%d/%m/%Y") if dt_val else ""
        
        col_b1, col_b2 = st.columns([1.5, 1])
        with col_b1:
            st.button(
                f"⚡ Copy Live Patient Status into {day_label}",
                key=f"btn_copy_live_{prefix_key}",
                on_click=_on_click_copy_live,
                args=(text_key,),
                use_container_width=True
            )

        with col_b2:
            st.button(
                f"📋 Blank 9-Point Template",
                key=f"btn_tpl_{prefix_key}",
                on_click=_on_click_blank_template,
                args=(text_key,),
                use_container_width=True
            )

        txt_val = st.text_area(
            f"{day_label} Progress & Management Plan Notes",
            value=st.session_state.get(text_key, ""),
            key=text_key,
            height=160,
            placeholder=f"Enter {day_label} clinical progress, hemodynamics, vitals, POCUS, treatments, and management plan..."
        )
        return date_str, txt_val

    # Ward First Review
    col_wr1, col_wr2 = st.columns(2)
    with col_wr1:
        str_wr_first, txt_wr_first = _render_day_block("Ward First Review (Admission Round)", "dt_wr_first", "txt_wr_first", "wr_first")

    with col_wr2:
        str_wr_predis, txt_wr_predis = _render_day_block("Predischarge Day Review", "dt_wr_predis", "txt_wr_predis", "wr_predis")

    st.markdown("---")
    st.subheader("🔄 Dynamic Follow-up Ward Reviews")
    st.caption("Add unlimited daily ward round notes for long hospital stays:")

    if "followup_review_count" not in st.session_state:
        st.session_state["followup_review_count"] = 2

    fu_count = st.session_state["followup_review_count"]

    fu_cols = st.columns(2)
    for i in range(1, fu_count + 1):
        c_idx = (i - 1) % 2
        with fu_cols[c_idx]:
            _render_day_block(f"Follow-up Review #{i}", f"dt_wr_fu_{i}", f"txt_wr_fu_{i}", f"wr_fu_{i}")

    col_btn1, col_btn2 = st.columns(2)
    with col_btn1:
        if st.button("➕ Add Follow-Up Ward Review / Daily Round Note", use_container_width=True):
            st.session_state["followup_review_count"] += 1
            st.rerun()
    with col_btn2:
        if fu_count > 1:
            if st.button("➖ Remove Last Follow-Up Review", use_container_width=True):
                st.session_state["followup_review_count"] -= 1
                st.rerun()

    st.markdown("---")
    txt_wr_overall = st.text_area("Overall Management Summary & Active Plan", value=st.session_state.get("txt_wr_overall", ""), key="txt_wr_overall", height=140, placeholder="e.g. Active issues: 1. Resolved CAP (completed 5d Augmentin), 2. HFrEF optimized on SGLT2i & ACEi")

    # --- Individual & Collective Daily Ward Round Note Generator ---
    st.markdown("---")
    st.markdown("#### 📥 Individual & Collective Daily Ward Round Note Generator")
    st.caption("Generate and download individual daily ward round progress notes OR compile all days into a single report.")

    review_opts = ["ALL Reviews Combined", "Ward First Review", "Predischarge Day Review"] + [f"Follow-Up Ward Review #{i}" for i in range(1, fu_count + 1)]

    col_wr_ex1, col_wr_ex2 = st.columns(2)
    with col_wr_ex1:
        sel_wr_day_export = st.selectbox(
            "Select Daily Ward Round to Preview / Export",
            review_opts,
            key="sel_wr_day_export"
        )

    # Build Map
    review_map = {
        "Ward First Review": (str_wr_first, txt_wr_first),
        "Predischarge Day Review": (str_wr_predis, txt_wr_predis)
    }
    for i in range(1, fu_count + 1):
        dt_fu_i = st.session_state.get(f"dt_wr_fu_{i}")
        str_fu_i = dt_fu_i.strftime("%d/%m/%Y") if dt_fu_i else ""
        txt_fu_i = st.session_state.get(f"txt_wr_fu_{i}", "")
        review_map[f"Follow-Up Ward Review #{i}"] = (str_fu_i, txt_fu_i)

    if sel_wr_day_export == "ALL Reviews Combined":
        all_day_lines = []
        for d_label, (d_date, d_text) in review_map.items():
            if d_text.strip():
                d_str = f" [{d_date}]" if d_date else ""
                all_day_lines.append(f"• {d_label}{d_str}: {d_text.strip()}")
        if txt_wr_overall.strip():
            all_day_lines.append(f"• Overall Management Summary: {txt_wr_overall.strip()}")
        wr_single_preview = "\n".join(all_day_lines) if all_day_lines else "• Nil ward round notes recorded."
    else:
        d_date, d_text = review_map.get(sel_wr_day_export, ("", ""))
        d_str = f" [{d_date}]" if d_date else ""
        wr_single_preview = f"• {sel_wr_day_export}{d_str}: {d_text.strip()}" if d_text.strip() else f"• Nil notes recorded for {sel_wr_day_export}."

    st.text_area(f"📋 Copyable Ward Round Progress Note ({sel_wr_day_export})", value=wr_single_preview, height=150, key="txt_wr_single_preview")

    def generate_single_wr_docx(day_title, day_date_str, day_content):
        wdoc = docx.Document()
        p_hdr = wdoc.add_paragraph()
        p_hdr.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r_title = p_hdr.add_run(f"ACUTE INTERNAL MEDICINE — DAILY WARD ROUND PROGRESS NOTE\n")
        r_title.bold = True
        r_title.font.size = Pt(14)
        
        patient_name = st.session_state.get('patient_name', '')
        rn_mrn = st.session_state.get('rn_mrn', '')
        ward_bed = st.session_state.get('ward_bed', '')
        vmo_hdr = f" | VMO: {st.session_state.get('txt_vmo_name', '')}" if st.session_state.get('txt_vmo_name') else ""
        
        p_pt = wdoc.add_paragraph()
        p_pt.add_run(f"Patient: {patient_name} | RN/MRN: {rn_mrn} | Ward/Bed: {ward_bed} | Physician: {st.session_state.get('txt_rev_physician', 'Dr Carmen Koay Gaik Bee')}{vmo_hdr}\n").bold = True
        p_pt.add_run(f"Review Date: {day_date_str if day_date_str else 'N/A'}\n")
        p_pt.add_run("-" * 75 + "\n")
        
        p_body = wdoc.add_paragraph()
        p_body.add_run(f"{day_title} Clinical Progression & Management Plan:\n").bold = True
        p_body.add_run(f"{day_content}\n")
        
        b_stream = io.BytesIO()
        wdoc.save(b_stream)
        b_stream.seek(0)
        return b_stream.getvalue()

    with col_wr_ex2:
        st.markdown(f"**Export {sel_wr_day_export} Note**")
        
        # Word
        single_docx_bytes = generate_single_wr_docx(sel_wr_day_export, review_map.get(sel_wr_day_export, ("", "")), wr_single_preview)
        st.download_button(
            label=f"📄 Download {sel_wr_day_export} Word (.docx)",
            data=single_docx_bytes,
            file_name=f"AIM_Ward_Note_{st.session_state.get('rn_mrn', 'Patient')}_{sel_wr_day_export.replace(' ', '_')}.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            use_container_width=True,
            key="btn_dl_single_wr_docx"
        )
