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
        crcl = float(crcl) if crcl is not None else 100.0
    except Exception:
        crcl = 100.0
        
    dosing_db = {
        "Tazosin (Piperacillin/Tazobactam)": {
            "normal": "4.5g QID (q6h) [4.5g reconstituted in 100 mL N/S over 4 hours]",
            "rec": "4.5g QID (q6h) [4.5g in 100 mL N/S over 4 hours]" if crcl > 40 else ("3.375g QID (q6h) [3.375g in 100 mL N/S over 4 hours]" if crcl >= 20 else "2.25g QID (q6h) [2.25g in 100 mL N/S over 4 hours]"),
            "hd": "2.25g QID (give 0.75g extra post-HD on dialysis days)",
            "notes": "4-hour extended infusion protocol for critical care / severe sepsis."
        },
        "Cefepime": {
            "normal": "2g TDS (q8h) [2g in 100 mL N/S over 3-4 hours]",
            "rec": "2g TDS (q8h)" if crcl > 50 else ("1g TDS (q8h)" if crcl >= 30 else ("1g BD (q12h)" if crcl >= 11 else "1g OD (q24h)")),
            "hd": "1g OD (q24h) [administer dose post-HD]",
            "notes": "Monitor for neurotoxicity / encephalopathy in unadjusted renal failure."
        },
        "Meropenem": {
            "normal": "1g TDS (q8h) [1g in 100 mL N/S over 3 hours]",
            "rec": "1g TDS (q8h)" if crcl > 50 else ("1g BD (q12h)" if crcl >= 26 else ("500mg BD (q12h)" if crcl >= 10 else "500mg OD (q24h)")),
            "hd": "500mg OD (q24h) [administer dose post-HD]",
            "notes": "Preferred agent in severe ESBL sepsis and intra-abdominal infections."
        },
        "Unasyn (Ampicillin/Sulbactam)": {
            "normal": "3g QID (q6h) [3g reconstituted in 100 mL N/S over 30-60 min]",
            "rec": "3g QID (q6h)" if crcl >= 30 else ("3g BD (q12h)" if crcl >= 15 else "3g OD (q24h)"),
            "hd": "3g OD (q24h) [administer dose post-HD]",
            "notes": "Excellent coverage for aspiration pneumonia & intra-abdominal infections."
        },
        "Ceftriaxone (Rocephin)": {
            "normal": "1g–2g OD (q24h)",
            "rec": "1g–2g OD (No renal adjustment required; dual hepatic/biliary elimination)",
            "hd": "1g–2g OD (No post-HD supplemental dose required)",
            "notes": "Maximum 2g/day if severe combined renal and hepatic dysfunction."
        },
        "Vancomycin": {
            "normal": "15–20 mg/kg q8–12h (Target trough 15–20 mcg/mL)",
            "rec": "15–20 mg/kg q8–12h" if crcl >= 50 else ("15–20 mg/kg q24h" if crcl >= 20 else "25–30 mg/kg Loading dose, then dose by serum trough levels"),
            "hd": "15–20 mg/kg loading, then dose per post-HD trough levels",
            "notes": "Strict therapeutic drug monitoring (TDM) required."
        },
        "Ciprofloxacin": {
            "normal": "400mg IV BD / 500mg PO BD",
            "rec": "400mg IV BD / 500mg PO BD" if crcl >= 50 else ("400mg IV BD / 500mg PO BD" if crcl >= 30 else "200–400mg IV OD / 250–500mg PO OD"),
            "hd": "250–500mg PO OD / 200–400mg IV OD post-HD",
            "notes": "Adjust dose in severe CKD."
        },
        "Levofloxacin": {
            "normal": "500mg–750mg OD",
            "rec": "500mg–750mg OD" if crcl >= 50 else ("500mg initial, then 250mg q24h" if crcl >= 20 else "500mg initial, then 250mg q48h"),
            "hd": "500mg initial, then 250mg q48h post-HD",
            "notes": "Atypical pneumonia & pyelonephritis dosing."
        },
        "Ceftazidime (Fortum)": {
            "normal": "1g–2g TDS (q8h)",
            "rec": "1g–2g TDS" if crcl >= 51 else ("1g BD (q12h)" if crcl >= 31 else ("1g OD (q24h)" if crcl >= 16 else ("500mg OD (q24h)" if crcl >= 6 else "500mg q48h"))),
            "hd": "1g loading, then 500mg post-HD",
            "notes": "Pseudomonas coverage."
        },
        "Acyclovir": {
            "normal": "5–10 mg/kg q8h",
            "rec": "5–10 mg/kg q8h" if crcl >= 50 else ("5–10 mg/kg q12h" if crcl >= 25 else ("5–10 mg/kg q24h" if crcl >= 10 else "2.5–5 mg/kg q24h")),
            "hd": "2.5–5 mg/kg q24h post-HD",
            "notes": "Ensure adequate IV hydration to prevent crystal nephropathy."
        }
    }
    return dosing_db.get(drug_name, {
        "normal": "Standard Dosing",
        "rec": f"Consult clinical pharmacist for CrCl {crcl:.1f} mL/min",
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

    st.subheader("Ward Clinical Progress & Hemodynamic Monitoring")
    col_prog1, col_prog2 = st.columns(2)
    with col_prog1:
        max_o2_modality = st.selectbox("Highest Oxygenation in Ward", ["Room Air", "Nasal Cannula", "Venturi Mask (VM)", "High Flow Mask (HFM)", "HFNC", "CPAP / BiPAP", "Invasive Mechanical Ventilation"], key="sel_max_o2")
        max_fio2 = st.text_input("Highest FiO2 % in Ward", value="", key="txt_max_fio2")
        o2_duration = st.text_input("Duration of High Flow Oxygenation (HFNC/NIV/IMV)", value="", key="txt_o2_duration")

    with col_prog2:
        o2_conc_dis = st.selectbox("Need Temporary Oxygen Concentrator at Discharge?", ["No", "Yes"], key="sel_o2_conc")
        o2_conc_duration = ""
        if o2_conc_dis == "Yes":
            o2_conc_duration = st.text_input("If Yes, Duration Needed", value="", key="txt_o2_conc_dur")
            
        inotropes_ward = st.multiselect(
            "Inotropes / Vasopressors Required in Ward",
            ["IV Noradrenaline", "IV Dobutamine", "IV Vasopressin", "IV Adrenaline", "IV Dopamine", "IV Milrinone", "IV Isoprenaline"],
            key="mult_inotropes_ward"
        )
        inotropes_remarks = st.text_input(
            "Ward Inotropes / Vasopressors Remarks (Max Dose, Duration & Off Date)",
            value="",
            key="txt_inotropes_remarks",
            placeholder="e.g. Max Noradrenaline 0.2 mcg/kg/min, weaned off 16/10/2026"
        )

    st.subheader("Standard Ward Care (To be Individualised)")
    st.caption("⚙️ Configure routine ward protocols and nursing targets for this patient.")
    col_so1, col_so2 = st.columns(2)
    with col_so1:
        txt_so_fluid_balance_aim = st.text_input("Fluid Balance Aim (e.g. Target Neutral / -500ml/24h)", value="Target Neutral (0 ml/24h)", key="txt_so_fluid_balance_aim")
        chk_so_salt = st.checkbox("Low Salt / Cardiac Diet Protocol", value=True, key="chk_so_salt")
        chk_so_dm_diet = st.checkbox("Diabetic (DM) Diet Protocol", key="chk_so_dm_diet")
        
        chk_so_cbg = st.checkbox("DXT / Reflo Monitoring Protocol", value=True, key="chk_so_cbg")
        txt_so_dxt_target = ""
        if chk_so_cbg:
            txt_so_dxt_target = st.text_input("DXT / Reflo Monitoring Target (mmol/L)", value="4.0 - 10.0 mmol/L", key="txt_so_dxt_target")

    with col_so2:
        chk_so_vte = st.checkbox("DVT Prophylaxis Order", value=True, key="chk_so_vte")
        so_vte_detail = ""
        if chk_so_vte:
            so_vte_detail = st.selectbox("DVT Regimen", ["SC Clexane / LMWH (1 mg/kg BD)", "SC Clexane / LMWH (1 mg/kg OD)", "SC Clexane / LMWH (40 mg OD)", "SC Heparin 5000u BD", "Mechanical IPC / TED Hose", "Withheld due to Bleeding Risk"], key="sel_so_vte_detail")
            
        chk_so_cardiac_mon = st.checkbox("Continuous Cardiac Telemetry / Monitoring", key="chk_so_cardiac_mon")
        chk_so_io = st.checkbox("Strict Input / Output (I/O) Charting", value=True, key="chk_so_io")
        chk_so_weight = st.checkbox("Daily Weight Monitoring Protocol", key="chk_so_weight")
        
        chk_so_fluid_res = st.checkbox("Fluid Restriction Protocol", key="chk_so_fluid_res")
        so_fluid_res_amount = ""
        if chk_so_fluid_res:
            so_fluid_res_amount = st.selectbox("Daily Fluid Limit", ["1.0 L/day", "1.2 L/day", "1.5 L/day", "2.0 L/day"], key="sel_so_fluid_res_amount")

    so_notes = st.text_input("Additional Standing Orders / Nursing Care Remarks", value="", key="txt_so_notes", placeholder="e.g. Target SBP 110-130 mmHg, SpO2 92-96%, call HO if urine <30ml/hr")

    st.subheader("Inpatient Medications & Treatment Administered")
    st.caption("⚡ Select inpatient medications administered. Configure Dose, Frequency, Date Start, and Date Complete to dynamically compile into summary outputs!")

    inmed_list = []
    
    st.markdown("#### 💉 Inpatient IV & Injectable Medications")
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
        chk_aug = st.checkbox("IV Augmentin (Amoxicillin/Clavulanic Acid)", key="chk_in_aug")
        if chk_aug:
            c_d, c_f = st.columns(2)
            aug_dose = c_d.selectbox("Dose", ["1.2g"], key="sel_in_aug_d")
            aug_freq = c_f.selectbox("Freq", ["BD", "TDS"], key="sel_in_aug_f")
            c_s, c_c = st.columns(2)
            aug_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_aug_s")
            aug_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_aug_c")
            aug_start = aug_s_dt.strftime("%d/%m/%Y") if aug_s_dt else ""
            aug_comp = aug_c_dt.strftime("%d/%m/%Y") if aug_c_dt else ""
            inmed_list.append(f"• IV Augmentin {aug_dose} {aug_freq} [Started: {aug_start if aug_start else 'N/A'} | Completed: {aug_comp if aug_comp else 'N/A'}]")

        # 3. IV Cloxacillin
        chk_cloxa_iv = st.checkbox("IV Cloxacillin", key="chk_in_cloxa_iv")
        if chk_cloxa_iv:
            c_d, c_f = st.columns(2)
            cloxa_iv_dose = c_d.selectbox("Dose", ["500 mg", "1 g", "2 g"], key="sel_in_cloxa_iv_d")
            cloxa_iv_freq = c_f.selectbox("Freq", ["QID", "TDS", "BD", "OD"], key="sel_in_cloxa_iv_f")
            c_s, c_c = st.columns(2)
            cloxa_iv_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_cloxa_iv_s")
            cloxa_iv_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_cloxa_iv_c")
            cloxa_iv_start = cloxa_iv_s_dt.strftime("%d/%m/%Y") if cloxa_iv_s_dt else ""
            cloxa_iv_comp = cloxa_iv_c_dt.strftime("%d/%m/%Y") if cloxa_iv_c_dt else ""
            inmed_list.append(f"• IV Cloxacillin {cloxa_iv_dose} {cloxa_iv_freq} [Started: {cloxa_iv_start if cloxa_iv_start else 'N/A'} | Completed: {cloxa_iv_comp if cloxa_iv_comp else 'N/A'}]")

        # 4. IV Cefazolin
        chk_cefaz_iv = st.checkbox("IV Cefazolin", key="chk_in_cefaz_iv")
        if chk_cefaz_iv:
            c_d, c_f = st.columns(2)
            cefaz_iv_dose = c_d.selectbox("Dose", ["1 g", "500 mg", "2 g"], key="sel_in_cefaz_iv_d")
            cefaz_iv_freq = c_f.selectbox("Freq", ["TDS", "BD", "OD"], key="sel_in_cefaz_iv_f")
            c_s, c_c = st.columns(2)
            cefaz_iv_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_cefaz_iv_s")
            cefaz_iv_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_cefaz_iv_c")
            cefaz_iv_start = cefaz_iv_s_dt.strftime("%d/%m/%Y") if cefaz_iv_s_dt else ""
            cefaz_iv_comp = cefaz_iv_c_dt.strftime("%d/%m/%Y") if cefaz_iv_c_dt else ""
            inmed_list.append(f"• IV Cefazolin {cefaz_iv_dose} {cefaz_iv_freq} [Started: {cefaz_iv_start if cefaz_iv_start else 'N/A'} | Completed: {cefaz_iv_comp if cefaz_iv_comp else 'N/A'}]")

        # 5. IV Meropenem
        chk_mero = st.checkbox("IV Meropenem", key="chk_in_mero")
        if chk_mero:
            c_d, c_f = st.columns(2)
            mero_dose = c_d.selectbox("Dose", ["500 mg", "1g", "2g"], key="sel_in_mero_d")
            mero_freq = c_f.selectbox("Freq", ["OD", "BD", "TDS"], key="sel_in_mero_f")
            c_s, c_c = st.columns(2)
            mero_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_mero_s")
            mero_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_mero_c")
            mero_start = mero_s_dt.strftime("%d/%m/%Y") if mero_s_dt else ""
            mero_comp = mero_c_dt.strftime("%d/%m/%Y") if mero_c_dt else ""
            inmed_list.append(f"• IV Meropenem {mero_dose} {mero_freq} [Started: {mero_start if mero_start else 'N/A'} | Completed: {mero_comp if mero_comp else 'N/A'}]")

        # 6. Tazosin
        chk_tazo = st.checkbox("IV Tazosin (Piperacillin/Tazobactam)", key="chk_in_tazo")
        if chk_tazo:
            c_d, c_f = st.columns(2)
            tazo_dose = c_d.selectbox("Dose", ["2.25g", "3.375g", "4.5g"], key="sel_in_tazo_d")
            tazo_freq = c_f.selectbox("Freq", ["OD", "BD", "TDS", "QID"], key="sel_in_tazo_f")
            c_s, c_c = st.columns(2)
            tazo_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_tazo_s")
            tazo_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_tazo_c")
            tazo_start = tazo_s_dt.strftime("%d/%m/%Y") if tazo_s_dt else ""
            tazo_comp = tazo_c_dt.strftime("%d/%m/%Y") if tazo_c_dt else ""
            inmed_list.append(f"• IV Tazosin {tazo_dose} {tazo_freq} [Started: {tazo_start if tazo_start else 'N/A'} | Completed: {tazo_comp if tazo_comp else 'N/A'}]")

        # 7. Cefepime
        chk_cefep = st.checkbox("IV Cefepime", key="chk_in_cefep")
        if chk_cefep:
            c_d, c_f = st.columns(2)
            cefep_dose = c_d.selectbox("Dose", ["1g", "2g"], key="sel_in_cefep_d")
            cefep_freq = c_f.selectbox("Freq", ["OD", "BD", "TDS"], key="sel_in_cefep_f")
            c_s, c_c = st.columns(2)
            cefep_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_cefep_s")
            cefep_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_cefep_c")
            cefep_start = cefep_s_dt.strftime("%d/%m/%Y") if cefep_s_dt else ""
            cefep_comp = cefep_c_dt.strftime("%d/%m/%Y") if cefep_c_dt else ""
            inmed_list.append(f"• IV Cefepime {cefep_dose} {cefep_freq} [Started: {cefep_start if cefep_start else 'N/A'} | Completed: {cefep_comp if cefep_comp else 'N/A'}]")

        # 8. Ceftriaxone
        chk_ceftri = st.checkbox("IV Ceftriaxone", key="chk_in_ceftri")
        if chk_ceftri:
            c_d, c_f = st.columns(2)
            ceftri_dose = c_d.selectbox("Dose", ["1g", "2g"], key="sel_in_ceftri_d")
            ceftri_freq = c_f.selectbox("Freq", ["OD", "BD"], key="sel_in_ceftri_f")
            c_s, c_c = st.columns(2)
            ceftri_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_ceftri_s")
            ceftri_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_ceftri_c")
            ceftri_start = ceftri_s_dt.strftime("%d/%m/%Y") if ceftri_s_dt else ""
            ceftri_comp = ceftri_c_dt.strftime("%d/%m/%Y") if ceftri_c_dt else ""
            inmed_list.append(f"• IV Ceftriaxone {ceftri_dose} {ceftri_freq} [Started: {ceftri_start if ceftri_start else 'N/A'} | Completed: {ceftri_comp if ceftri_comp else 'N/A'}]")

        # 9. Fortum
        chk_fortum = st.checkbox("IV Fortum (Ceftazidime)", key="chk_in_fortum")
        if chk_fortum:
            c_d, c_f = st.columns(2)
            fortum_dose = c_d.selectbox("Dose", ["1g", "2g"], key="sel_in_fortum_d")
            fortum_freq = c_f.selectbox("Freq", ["OD", "BD", "TDS", "QID"], key="sel_in_fortum_f")
            c_s, c_c = st.columns(2)
            fortum_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_fortum_s")
            fortum_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_fortum_c")
            fortum_start = fortum_s_dt.strftime("%d/%m/%Y") if fortum_s_dt else ""
            fortum_comp = fortum_c_dt.strftime("%d/%m/%Y") if fortum_c_dt else ""
            inmed_list.append(f"• IV Fortum (Ceftazidime) {fortum_dose} {fortum_freq} [Started: {fortum_start if fortum_start else 'N/A'} | Completed: {fortum_comp if fortum_comp else 'N/A'}]")

    with ci_2:
        # 10. IV Hydrocortisone
        chk_hcort = st.checkbox("IV Hydrocortisone", key="chk_in_hcort")
        if chk_hcort:
            c_d, c_f = st.columns(2)
            hcort_dose = c_d.selectbox("Dose", ["50 mg", "100 mg", "200 mg"], key="sel_in_hcort_d")
            hcort_freq = c_f.selectbox("Freq", ["QID", "TDS", "BD", "OD"], key="sel_in_hcort_f")
            c_s, c_c = st.columns(2)
            hcort_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_hcort_s")
            hcort_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_hcort_c")
            hcort_start = hcort_s_dt.strftime("%d/%m/%Y") if hcort_s_dt else ""
            hcort_comp = hcort_c_dt.strftime("%d/%m/%Y") if hcort_c_dt else ""
            inmed_list.append(f"• IV Hydrocortisone {hcort_dose} {hcort_freq} [Started: {hcort_start if hcort_start else 'N/A'} | Completed: {hcort_comp if hcort_comp else 'N/A'}]")

        # 11. IV Dexa
        chk_dexain = st.checkbox("IV Dexamethasone", key="chk_in_dexain")
        if chk_dexain:
            c_d, c_f = st.columns(2)
            dexain_dose = c_d.selectbox("Dose", ["4 mg", "6 mg", "8 mg"], key="sel_in_dexain_d")
            dexain_freq = c_f.selectbox("Freq", ["OD", "BD"], key="sel_in_dexain_f")
            c_s, c_c = st.columns(2)
            dexain_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_dexain_s")
            dexain_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_dexain_c")
            dexain_start = dexain_s_dt.strftime("%d/%m/%Y") if dexain_s_dt else ""
            dexain_comp = dexain_c_dt.strftime("%d/%m/%Y") if dexain_c_dt else ""
            inmed_list.append(f"• IV Dexamethasone {dexain_dose} {dexain_freq} [Started: {dexain_start if dexain_start else 'N/A'} | Completed: {dexain_comp if dexain_comp else 'N/A'}]")

        # 12. IV Pantoprazole
        chk_pantoin = st.checkbox("IV Pantoprazole", key="chk_in_panto")
        if chk_pantoin:
            c_d, c_f = st.columns(2)
            pantoin_dose = c_d.selectbox("Dose", ["40 mg", "80 mg"], key="sel_in_panto_d")
            pantoin_freq = c_f.selectbox("Freq", ["OD", "BD", "Infusion"], key="sel_in_panto_f")
            c_s, c_c = st.columns(2)
            pantoin_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_panto_s")
            pantoin_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_panto_c")
            pantoin_start = pantoin_s_dt.strftime("%d/%m/%Y") if pantoin_s_dt else ""
            pantoin_comp = pantoin_c_dt.strftime("%d/%m/%Y") if pantoin_c_dt else ""
            inmed_list.append(f"• IV Pantoprazole {pantoin_dose} {pantoin_freq} [Started: {pantoin_start if pantoin_start else 'N/A'} | Completed: {pantoin_comp if pantoin_comp else 'N/A'}]")

        # 13. IV GTN
        chk_gtnin = st.checkbox("IV GTN Infusion", key="chk_in_gtn")
        if chk_gtnin:
            c_s, c_c = st.columns(2)
            gtnin_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_gtn_s")
            gtnin_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_gtn_c")
            gtnin_start = gtnin_s_dt.strftime("%d/%m/%Y") if gtnin_s_dt else ""
            gtnin_comp = gtnin_c_dt.strftime("%d/%m/%Y") if gtnin_c_dt else ""
            inmed_list.append(f"• IV GTN Infusion [Started: {gtnin_start if gtnin_start else 'N/A'} | Completed: {gtnin_comp if gtnin_comp else 'N/A'}]")

        # 14. Nebuliser Salbutamol
        chk_salb = st.checkbox("Nebuliser Salbutamol", key="chk_in_salb")
        if chk_salb:
            c_f = st.selectbox("Freq", ["2 hrly", "4 hrly", "6 hrly", "PRN", "STAT"], key="sel_in_salb_f")
            c_s, c_c = st.columns(2)
            salb_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_salb_s")
            salb_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_salb_c")
            salb_start = salb_s_dt.strftime("%d/%m/%Y") if salb_s_dt else ""
            salb_comp = salb_c_dt.strftime("%d/%m/%Y") if salb_c_dt else ""
            inmed_list.append(f"• Nebuliser Salbutamol {c_f} [Started: {salb_start if salb_start else 'N/A'} | Completed: {salb_comp if salb_comp else 'N/A'}]")

        # 14b. Nebuliser Combivent
        chk_comb_neb = st.checkbox("Nebuliser Combivent", key="chk_in_comb_neb")
        if chk_comb_neb:
            c_f = st.selectbox("Freq", ["4 hrly", "6 hrly", "PRN", "STAT"], key="sel_in_comb_f")
            c_s, c_c = st.columns(2)
            comb_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_comb_s")
            comb_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_comb_c")
            comb_start = comb_s_dt.strftime("%d/%m/%Y") if comb_s_dt else ""
            comb_comp = comb_c_dt.strftime("%d/%m/%Y") if comb_c_dt else ""
            inmed_list.append(f"• Nebuliser Combivent {c_f} [Started: {comb_start if comb_start else 'N/A'} | Completed: {comb_comp if comb_comp else 'N/A'}]")

        # 14c. Neb GTN 5 mg PRN
        chk_gtn_neb = st.checkbox("Neb GTN 5 mg PRN", key="chk_in_gtn_neb")
        if chk_gtn_neb:
            c_s, c_c = st.columns(2)
            gtn_n_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_gtn_n_s")
            gtn_n_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_gtn_n_c")
            gtn_n_start = gtn_n_s_dt.strftime("%d/%m/%Y") if gtn_n_s_dt else ""
            gtn_n_comp = gtn_n_c_dt.strftime("%d/%m/%Y") if gtn_n_c_dt else ""
            inmed_list.append(f"• Neb GTN 5 mg PRN [Started: {gtn_n_start if gtn_n_start else 'N/A'} | Completed: {gtn_n_comp if gtn_n_comp else 'N/A'}]")

        # 15. Neb Pulmicort
        chk_comb = st.checkbox("Nebuliser Pulmicort (Budesonide)", key="chk_in_pulm")
        if chk_comb:
            c_d = st.selectbox("Dose", ["0.5mg", "1mg"], key="sel_in_pulm_d")
            c_s, c_c = st.columns(2)
            pulm_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_pulm_s")
            pulm_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_pulm_c")
            pulm_start = pulm_s_dt.strftime("%d/%m/%Y") if pulm_s_dt else ""
            pulm_comp = pulm_c_dt.strftime("%d/%m/%Y") if pulm_c_dt else ""
            inmed_list.append(f"• Nebuliser Pulmicort {c_d} [Started: {pulm_start if pulm_start else 'N/A'} | Completed: {pulm_comp if pulm_comp else 'N/A'}]")

        # 16. IV Acyclovir
        chk_acyclo = st.checkbox("IV Acyclovir", key="chk_in_acyclo")
        if chk_acyclo:
            c_d, c_f = st.columns(2)
            acyclo_dose = c_d.selectbox("Dose", ["5 mg/kg", "10 mg/kg"], key="sel_in_acyclo_d")
            acyclo_freq = c_f.selectbox("Freq", ["TDS", "BD"], key="sel_in_acyclo_f")
            c_s, c_c = st.columns(2)
            acyclo_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_acyclo_s")
            acyclo_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_acyclo_c")
            acyclo_start = acyclo_s_dt.strftime("%d/%m/%Y") if acyclo_s_dt else ""
            acyclo_comp = acyclo_c_dt.strftime("%d/%m/%Y") if acyclo_c_dt else ""
            inmed_list.append(f"• IV Acyclovir {acyclo_dose} {acyclo_freq} [Started: {acyclo_start if acyclo_start else 'N/A'} | Completed: {acyclo_comp if acyclo_comp else 'N/A'}]")

    st.markdown("#### 💊 Inpatient Oral Medications Administered")
    co_1, co_2 = st.columns(2)
    with co_1:
        # 1. Oral Augmentin
        chk_in_o_aug = st.checkbox("Oral Augmentin", key="chk_in_o_aug")
        if chk_in_o_aug:
            c_d, c_f = st.columns(2)
            o_aug_d = c_d.selectbox("Dose", ["625 mg", "375 mg", "1 g"], key="sel_in_o_aug_d")
            o_aug_f = c_f.selectbox("Freq", ["TDS", "BD", "OD"], key="sel_in_o_aug_f")
            c_s, c_c = st.columns(2)
            o_aug_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_aug_s")
            o_aug_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_aug_c")
            st_str = o_aug_s_dt.strftime("%d/%m/%Y") if o_aug_s_dt else ""
            cp_str = o_aug_c_dt.strftime("%d/%m/%Y") if o_aug_c_dt else ""
            inmed_list.append(f"• Oral Augmentin {o_aug_d} {o_aug_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 2. Oral Unasyn
        chk_in_o_unasyn = st.checkbox("Oral Unasyn (Sultamicillin)", key="chk_in_o_unasyn")
        if chk_in_o_unasyn:
            c_d, c_f = st.columns(2)
            o_unasyn_d = c_d.selectbox("Dose", ["375 mg", "750 mg"], key="sel_in_o_unasyn_d")
            o_unasyn_f = c_f.selectbox("Freq", ["BD", "TDS"], key="sel_in_o_unasyn_f")
            c_s, c_c = st.columns(2)
            o_unasyn_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_unasyn_s")
            o_unasyn_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_unasyn_c")
            st_str = o_unasyn_s_dt.strftime("%d/%m/%Y") if o_unasyn_s_dt else ""
            cp_str = o_unasyn_c_dt.strftime("%d/%m/%Y") if o_unasyn_c_dt else ""
            inmed_list.append(f"• Oral Unasyn {o_unasyn_d} {o_unasyn_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 3. Oral Clindamycin
        chk_in_o_clinda = st.checkbox("Oral Clindamycin", key="chk_in_o_clinda")
        if chk_in_o_clinda:
            c_d, c_f = st.columns(2)
            o_clinda_d = c_d.selectbox("Dose", ["300 mg", "150 mg", "450 mg", "600 mg"], key="sel_in_o_clinda_d")
            o_clinda_f = c_f.selectbox("Freq", ["TDS", "QID", "BD"], key="sel_in_o_clinda_f")
            c_s, c_c = st.columns(2)
            o_clinda_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_clinda_s")
            o_clinda_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_clinda_c")
            st_str = o_clinda_s_dt.strftime("%d/%m/%Y") if o_clinda_s_dt else ""
            cp_str = o_clinda_c_dt.strftime("%d/%m/%Y") if o_clinda_c_dt else ""
            inmed_list.append(f"• Oral Clindamycin {o_clinda_d} {o_clinda_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 4. Oral Cloxacillin
        chk_in_o_cloxa = st.checkbox("Oral Cloxacillin", key="chk_in_o_cloxa")
        if chk_in_o_cloxa:
            c_d, c_f = st.columns(2)
            o_cloxa_d = c_d.selectbox("Dose", ["500 mg", "1 g"], key="sel_in_o_cloxa_d")
            o_cloxa_f = c_f.selectbox("Freq", ["QID", "TDS", "BD", "OD"], key="sel_in_o_cloxa_f")
            c_s, c_c = st.columns(2)
            o_cloxa_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_cloxa_s")
            o_cloxa_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_cloxa_c")
            st_str = o_cloxa_s_dt.strftime("%d/%m/%Y") if o_cloxa_s_dt else ""
            cp_str = o_cloxa_c_dt.strftime("%d/%m/%Y") if o_cloxa_c_dt else ""
            inmed_list.append(f"• Oral Cloxacillin {o_cloxa_d} {o_cloxa_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 5. Oral Ciprofloxacin
        chk_in_o_cipro = st.checkbox("Oral Ciprofloxacin", key="chk_in_o_cipro")
        if chk_in_o_cipro:
            c_d, c_f = st.columns(2)
            o_cipro_d = c_d.selectbox("Dose", ["500 mg", "250 mg", "750 mg"], key="sel_in_o_cipro_d")
            o_cipro_f = c_f.selectbox("Freq", ["BD", "OD"], key="sel_in_o_cipro_f")
            c_s, c_c = st.columns(2)
            o_cipro_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_cipro_s")
            o_cipro_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_cipro_c")
            st_str = o_cipro_s_dt.strftime("%d/%m/%Y") if o_cipro_s_dt else ""
            cp_str = o_cipro_c_dt.strftime("%d/%m/%Y") if o_cipro_c_dt else ""
            inmed_list.append(f"• Oral Ciprofloxacin {o_cipro_d} {o_cipro_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 6. Oral Felodipine
        chk_in_o_felod = st.checkbox("Oral Felodipine", key="chk_in_o_felod")
        if chk_in_o_felod:
            c_d, c_f = st.columns(2)
            o_felod_d = c_d.selectbox("Dose", ["5 mg", "10 mg"], key="sel_in_o_felod_d")
            o_felod_f = c_f.selectbox("Freq", ["OD", "BD"], key="sel_in_o_felod_f")
            c_s, c_c = st.columns(2)
            o_felod_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_felod_s")
            o_felod_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_felod_c")
            st_str = o_felod_s_dt.strftime("%d/%m/%Y") if o_felod_s_dt else ""
            cp_str = o_felod_c_dt.strftime("%d/%m/%Y") if o_felod_c_dt else ""
            inmed_list.append(f"• Oral Felodipine {o_felod_d} {o_felod_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 7. Oral Amlodipine
        chk_in_o_amlo = st.checkbox("Oral Amlodipine", key="chk_in_o_amlo")
        if chk_in_o_amlo:
            c_d, c_f = st.columns(2)
            o_amlo_d = c_d.selectbox("Dose", ["10 mg", "5 mg"], key="sel_in_o_amlo_d")
            o_amlo_f = c_f.selectbox("Freq", ["OD", "BD"], key="sel_in_o_amlo_f")
            c_s, c_c = st.columns(2)
            o_amlo_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_amlo_s")
            o_amlo_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_amlo_c")
            st_str = o_amlo_s_dt.strftime("%d/%m/%Y") if o_amlo_s_dt else ""
            cp_str = o_amlo_c_dt.strftime("%d/%m/%Y") if o_amlo_c_dt else ""
            inmed_list.append(f"• Oral Amlodipine {o_amlo_d} {o_amlo_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 8. Oral Prazosin
        chk_in_o_prazo = st.checkbox("Oral Prazosin", key="chk_in_o_prazo")
        if chk_in_o_prazo:
            c_d, c_f = st.columns(2)
            o_prazo_d = c_d.selectbox("Dose", ["0.5 mg", "1 mg", "1.5 mg", "2 mg", "2.5 mg", "3 mg", "3.5 mg", "4 mg", "4.5 mg", "5 mg"], key="sel_in_o_prazo_d")
            o_prazo_f = c_f.selectbox("Freq", ["BD", "TDS", "QID", "OD"], key="sel_in_o_prazo_f")
            c_s, c_c = st.columns(2)
            o_prazo_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_prazo_s")
            o_prazo_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_prazo_c")
            st_str = o_prazo_s_dt.strftime("%d/%m/%Y") if o_prazo_s_dt else ""
            cp_str = o_prazo_c_dt.strftime("%d/%m/%Y") if o_prazo_c_dt else ""
            inmed_list.append(f"• Oral Prazosin {o_prazo_d} {o_prazo_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

    with co_2:
        # 9. Oral Bisoprolol
        chk_in_o_biso = st.checkbox("Oral Bisoprolol", key="chk_in_o_biso")
        if chk_in_o_biso:
            c_d, c_f = st.columns(2)
            o_biso_d = c_d.selectbox("Dose", ["2.5 mg", "1.25 mg", "3.75 mg", "5 mg", "7.5 mg", "10 mg"], key="sel_in_o_biso_d")
            o_biso_f = c_f.selectbox("Freq", ["OD", "BD"], key="sel_in_o_biso_f")
            c_s, c_c = st.columns(2)
            o_biso_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_biso_s")
            o_biso_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_biso_c")
            st_str = o_biso_s_dt.strftime("%d/%m/%Y") if o_biso_s_dt else ""
            cp_str = o_biso_c_dt.strftime("%d/%m/%Y") if o_biso_c_dt else ""
            inmed_list.append(f"• Oral Bisoprolol {o_biso_d} {o_biso_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 10. Oral Metoprolol
        chk_in_o_metop = st.checkbox("Oral Metoprolol", key="chk_in_o_metop")
        if chk_in_o_metop:
            c_d, c_f = st.columns(2)
            o_metop_d = c_d.selectbox("Dose", ["25 mg", "50 mg", "75 mg", "100 mg"], key="sel_in_o_metop_d")
            o_metop_f = c_f.selectbox("Freq", ["OD", "BD"], key="sel_in_o_metop_f")
            c_s, c_c = st.columns(2)
            o_metop_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_metop_s")
            o_metop_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_metop_c")
            st_str = o_metop_s_dt.strftime("%d/%m/%Y") if o_metop_s_dt else ""
            cp_str = o_metop_c_dt.strftime("%d/%m/%Y") if o_metop_c_dt else ""
            inmed_list.append(f"• Oral Metoprolol {o_metop_d} {o_metop_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 11. Oral Carvedilol
        chk_in_o_carved = st.checkbox("Oral Carvedilol", key="chk_in_o_carved")
        if chk_in_o_carved:
            c_d, c_f = st.columns(2)
            o_carved_d = c_d.selectbox("Dose", ["3.125 mg", "6.25 mg", "12.5 mg", "25 mg"], key="sel_in_o_carved_d")
            o_carved_f = c_f.selectbox("Freq", ["BD", "OD"], key="sel_in_o_carved_f")
            c_s, c_c = st.columns(2)
            o_carved_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_carved_s")
            o_carved_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_carved_c")
            st_str = o_carved_s_dt.strftime("%d/%m/%Y") if o_carved_s_dt else ""
            cp_str = o_carved_c_dt.strftime("%d/%m/%Y") if o_carved_c_dt else ""
            inmed_list.append(f"• Oral Carvedilol {o_carved_d} {o_carved_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 12. Oral Spironolactone
        chk_in_o_spiro = st.checkbox("Oral Spironolactone", key="chk_in_o_spiro")
        if chk_in_o_spiro:
            c_d, c_f = st.columns(2)
            o_spiro_d = c_d.selectbox("Dose", ["25 mg", "12.5 mg", "37.5 mg", "50 mg", "75 mg", "100 mg"], key="sel_in_o_spiro_d")
            o_spiro_f = c_f.selectbox("Freq", ["OD", "BD"], key="sel_in_o_spiro_f")
            c_s, c_c = st.columns(2)
            o_spiro_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_spiro_s")
            o_spiro_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_spiro_c")
            st_str = o_spiro_s_dt.strftime("%d/%m/%Y") if o_spiro_s_dt else ""
            cp_str = o_spiro_c_dt.strftime("%d/%m/%Y") if o_spiro_c_dt else ""
            inmed_list.append(f"• Oral Spironolactone {o_spiro_d} {o_spiro_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 13. Oral Frusemide
        chk_in_o_fruse = st.checkbox("Oral Frusemide", key="chk_in_o_fruse")
        if chk_in_o_fruse:
            c_d, c_f = st.columns(2)
            o_fruse_d = c_d.selectbox("Dose", ["40 mg", "20 mg", "60 mg", "80 mg"], key="sel_in_o_fruse_d")
            o_fruse_f = c_f.selectbox("Freq", ["OD", "BD", "TDS", "QID"], key="sel_in_o_fruse_f")
            c_s, c_c = st.columns(2)
            o_fruse_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_fruse_s")
            o_fruse_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_fruse_c")
            st_str = o_fruse_s_dt.strftime("%d/%m/%Y") if o_fruse_s_dt else ""
            cp_str = o_fruse_c_dt.strftime("%d/%m/%Y") if o_fruse_c_dt else ""
            inmed_list.append(f"• Oral Frusemide {o_fruse_d} {o_fruse_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 14. Oral Dapagliflozin
        chk_in_o_dapa = st.checkbox("Oral Dapagliflozin", key="chk_in_o_dapa")
        if chk_in_o_dapa:
            c_d, c_f = st.columns(2)
            o_dapa_d = c_d.selectbox("Dose", ["10 mg"], key="sel_in_o_dapa_d")
            o_dapa_f = c_f.selectbox("Freq", ["OD"], key="sel_in_o_dapa_f")
            c_s, c_c = st.columns(2)
            o_dapa_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_dapa_s")
            o_dapa_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_dapa_c")
            st_str = o_dapa_s_dt.strftime("%d/%m/%Y") if o_dapa_s_dt else ""
            cp_str = o_dapa_c_dt.strftime("%d/%m/%Y") if o_dapa_c_dt else ""
            inmed_list.append(f"• Oral Dapagliflozin {o_dapa_d} {o_dapa_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

        # 15. Oral Empagliflozin
        chk_in_o_empa = st.checkbox("Oral Empagliflozin", key="chk_in_o_empa")
        if chk_in_o_empa:
            c_d, c_f = st.columns(2)
            o_empa_d = c_d.selectbox("Dose", ["10 mg", "12.5 mg", "25 mg"], key="sel_in_o_empa_d")
            o_empa_f = c_f.selectbox("Freq", ["OD"], key="sel_in_o_empa_f")
            c_s, c_c = st.columns(2)
            o_empa_s_dt = c_s.date_input("Date Start", value=None, format="DD/MM/YYYY", key="txt_in_o_empa_s")
            o_empa_c_dt = c_c.date_input("Date Complete", value=None, format="DD/MM/YYYY", key="txt_in_o_empa_c")
            st_str = o_empa_s_dt.strftime("%d/%m/%Y") if o_empa_s_dt else ""
            cp_str = o_empa_c_dt.strftime("%d/%m/%Y") if o_empa_c_dt else ""
            inmed_list.append(f"• Oral Empagliflozin {o_empa_d} {o_empa_f} [Started: {st_str if st_str else 'N/A'} | Completed: {cp_str if cp_str else 'N/A'}]")

    inmed_custom = st.text_area("Other Inpatient Medications / Infusions Administered", value="", key="txt_inmed_custom", placeholder="e.g. IV Magnesium Sulfate 2g STAT, IV Potassium Chloride 40 mmol infusion")

    

    st.subheader("🩺 Venous Excess Ultrasound Score (VExUS) & POCUS Assessment")
    st.caption("⚡ Assess systemic venous congestion, lung ultrasound score, and fluid responsiveness in real-time.")

    c_vex1, c_vex2, c_vex3, c_vex4 = st.columns(4)
    with c_vex1:
        ivc_diam_cm = st.number_input("IVC Diameter (cm)", min_value=0.5, max_value=5.0, value=1.8, step=0.1, key="num_ivc_diam")
        ivc_col_pct = st.selectbox("IVC Collapsibility", ["Collapsible (>50%)", "Plump (<50% collapse)", "Distended (0% collapse)"], key="sel_ivc_col")
    with c_vex2:
        hep_vein = st.selectbox("Hepatic Vein Doppler", ["Normal (S > D)", "Mild Abnormal (S < D)", "Severe Abnormal (Reversed S-wave)"], key="sel_hep_vein")
    with c_vex3:
        port_vein = st.selectbox("Portal Vein Doppler", ["Normal (<30% Pulsatility)", "Mild Pulsatile (30-49% Pulsatility)", "Severe Pulsatile (≥50% Pulsatility)"], key="sel_port_vein")
    with c_vex4:
        renal_vein = st.selectbox("Intrarenal Vein Doppler", ["Normal (Continuous Flow)", "Mild Pulsatile (Biphasic S & D)", "Severe Pulsatile (Monomorphic Diastolic)"], key="sel_renal_vein")

    # VExUS Grade Calculation
    sev_cnt = 0
    if "Severe" in hep_vein: sev_cnt += 1
    if "Severe" in port_vein: sev_cnt += 1
    if "Severe" in renal_vein: sev_cnt += 1

    vexus_grade = "VExUS Grade 0 (No Congestion)"
    if ivc_diam_cm >= 2.0 or ivc_col_pct != "Collapsible (>50%)":
        if sev_cnt >= 2:
            vexus_grade = "VExUS Grade 3 (Severe Congestion)"
        elif sev_cnt == 1:
            vexus_grade = "VExUS Grade 2 (Moderate Congestion)"
        else:
            vexus_grade = "VExUS Grade 1 (Mild Congestion)"

    c_vmet1, c_vmet2, c_vmet3 = st.columns([1.5, 1.5, 2])
    with c_vmet1:
        st.metric("VExUS Grade", vexus_grade, delta="No Venous Congestion" if "Grade 0" in vexus_grade else "Venous Congestion Alert!", delta_color="normal" if "Grade 0" in vexus_grade else "inverse")
    with c_vmet2:
        lus_score = st.number_input("12-Zone Lung Ultrasound Score (0-36)", min_value=0, max_value=36, value=2, step=1, key="num_lus_score")
        st.caption("0-5: Normal | 6-14: Mild-Mod | ≥15: Severe B-pattern")
    with c_vmet3:
        plr_responsive = st.selectbox("Passive Leg Raising (PLR) Responsiveness", ["Fluid Responsive (ΔSV / ΔVTI > 10%)", "Non-Responsive", "Equivocal / Not Tested"], key="sel_plr_resp")
        vti_var_pct = st.number_input("VTI / SV Variation (Δ%)", min_value=0.0, max_value=100.0, value=5.0, step=0.5, key="num_vti_var")

    st.markdown("#### 🔍 Additional POCUS Findings & Diagnostics")
    pocus_lung = st.text_input("POCUS Lung (e.g. B-lines, pleural effusion, sliding)", value="", key="txt_pocus_lung")
    pocus_heart = st.text_input("POCUS Cardiac (EF, RV strain, pericardial fluid)", value="", key="txt_pocus_heart")
    pocus_plr = st.text_input("Passive Leg Raising Remarks", value="", key="txt_pocus_plr")
    pocus_vessels = st.text_input("POCUS Vessels / DVT Scan", value="", key="txt_pocus_vessels")
    pocus_others = st.text_input("POCUS Others", value="", key="txt_pocus_others")
    pocus_interp = st.text_area("Clinical Interpretation & Hemodynamic Impression", value="", key="txt_pocus_interp")
    
    ecg_findings = st.text_area("ECG Findings", value="", key="txt_ecg")
    cxr_findings = st.text_area("CXR Findings", value="", key="txt_cxr")
    other_ix = st.text_area("Other Imaging / Diagnostics (CT / Echo / MRI / Ultrasound)", value="", key="txt_other_ix")

    st.subheader("Inpatient Procedures")
    col_pr1, col_pr2 = st.columns(2)
    with col_pr1:
        proc_pleural = st.checkbox("Pleural Aspiration / Chest Tube Drainage", key="chk_proc_pleural")
        proc_pleural_detail = ""
        proc_pleural_date = ""
        if proc_pleural:
            c_d, c_t = st.columns([1, 1])
            p_dt = c_d.date_input("Procedure Date", value=None, format="DD/MM/YYYY", key="dt_proc_pleural")
            proc_pleural_date = p_dt.strftime("%d/%m/%Y") if p_dt else ""
            proc_pleural_detail = c_t.text_input("Fluid Nature / Output", value="", key="txt_proc_pleural_det", placeholder="e.g. Exudative, 800ml amber fluid")

        proc_ascitic = st.checkbox("Diagnostic / Therapeutic Paracentesis", key="chk_proc_ascitic")
        proc_ascitic_detail = ""
        proc_ascitic_date = ""
        if proc_ascitic:
            c_d, c_t = st.columns([1, 1])
            p_dt = c_d.date_input("Procedure Date", value=None, format="DD/MM/YYYY", key="dt_proc_ascitic")
            proc_ascitic_date = p_dt.strftime("%d/%m/%Y") if p_dt else ""
            proc_ascitic_detail = c_t.text_input("Fluid Nature / SAAG / WBC", value="", key="txt_proc_ascitic_det", placeholder="e.g. SAAG >11 g/L, WBC 150/uL")

        proc_lp = st.checkbox("Lumbar Puncture (LP)", key="chk_proc_lp")
        proc_lp_detail = ""
        proc_lp_date = ""
        if proc_lp:
            c_d, c_t = st.columns([1, 1])
            p_dt = c_d.date_input("Procedure Date", value=None, format="DD/MM/YYYY", key="dt_proc_lp")
            proc_lp_date = p_dt.strftime("%d/%m/%Y") if p_dt else ""
            proc_lp_detail = c_t.text_input("Opening Pressure / CSF Analysis", value="", key="txt_proc_lp_det", placeholder="e.g. OP 18 cmH2O, Protein 0.8 g/L")

    with col_pr2:
        proc_cvl = st.checkbox("Central Venous Line (CVL) Insertion", key="chk_proc_cvl")
        proc_cvl_detail = ""
        if proc_cvl:
            proc_cvl_detail = st.text_input("Site & Line Days", value="", key="txt_proc_cvl_det", placeholder="e.g. Right Internal Jugular, 5 days")

        proc_hd_cath = st.checkbox("Acute Dialysis Catheter (Vascath)", key="chk_proc_hd_cath")
        proc_hd_detail = ""
        if proc_hd_cath:
            proc_hd_detail = st.text_input("Site & Days", value="", key="txt_proc_hd_det", placeholder="e.g. Right Femoral, removed on D3")

        proc_others_chk = st.checkbox("Other Inpatient Procedures", key="chk_proc_others")
        proc_others_detail = ""
        if proc_others_chk:
            proc_others_detail = st.text_input("Details", value="", key="txt_proc_others_det", placeholder="e.g. Bronchoscopy, Arterial Line, Intubation")

    # Acute Dialysis Requirement
    st.markdown("**Acute Renal Replacement Therapy (RRT) / Dialysis in Ward**")
    dialysis_needed = st.selectbox("Required Acute Dialysis in Ward?", ["No", "Yes"], key="sel_dialysis_needed")
    dialysis_mode = ""
    dialysis_date = ""
    renal_recovery = ""
    if dialysis_needed == "Yes":
        c_d1, c_d2, c_d3 = st.columns(3)
        with c_d1:
            dialysis_mode = st.selectbox("Dialysis Modality", ["Intermittent Hemodialysis (IHD)", "SLED / SLEDD", "CRRT (CVVH / CVVHDF)", "Acute Peritoneal Dialysis"], key="sel_dialysis_mode")
        with c_d2:
            d_dt = st.date_input("Last Session Date", value=None, format="DD/MM/YYYY", key="dt_dialysis")
            dialysis_date = d_dt.strftime("%d/%m/%Y") if d_dt else ""
        with c_d3:
            renal_recovery = st.selectbox("Renal Recovery Status", ["Partial Recovery", "Complete Recovery", "Dialysis Dependent at Discharge"], key="sel_renal_recovery")

    st.subheader("Resuscitation Status & Ceiling of Care Directive")
    col_res1, col_res2 = st.columns(2)
    with col_res1:
        Advance_directive = st.selectbox("Advanced Care Directive / Patient Wish", ["Not Discussed", "Wants Full Resuscitation", "Wants Comfort Care Only", "Appointed Medical Surrogate"], key="sel_adv_directive")
        resus_code_selected = st.multiselect("Resuscitation Code Order", ["Full Code", "DNAR (Do Not Attempt Resuscitation)", "DNI (Do Not Intubate)", "Comfort Measures Only", "ICU / HDU Transfer Allowed", "Ward Bound Care Only"], key="sel_resus_status")
        resus_status = resus_code_selected
        ceiling_str = ", ".join(resus_code_selected) if resus_code_selected else "Ward Bound Care"
    with col_res2:
        resus_discussion = st.text_area("Resuscitation / Ceiling of Care Discussion Notes", value="", key="txt_resus_discussion", placeholder="e.g. Discussed with family on 14/10/2026 regarding prognosis. Agreed for ward-bound ceiling of care, DNAR in event of cardiac arrest.")
        resus_notes = resus_discussion

    st.markdown("---")

    # Section 2: Bedside Critical Care & Haemodynamic Calculators
    st.subheader("🏥 Bedside Critical Care & Haemodynamic Calculators")
    st.caption("⚡ Auto-calculates MAP, Target MAP, Shock Index, P/F Ratio, S/F Ratio, A-a Gradient, ROX Index, eGFR (CKD-EPI 2021), and Cockcroft-Gault CrCl in real-time!")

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
        paco2_mmHg = st.number_input("PaCO2 (mmHg) [from ABG]", min_value=0.0, max_value=150.0, value=40.0, step=1.0, key="num_paco2_mmHg")
        serum_lactate = st.number_input("Serum Lactate (mmol/L)", min_value=0.0, max_value=30.0, value=1.2, step=0.1, key="num_serum_lactate")

    # Live Calculations
    calc_map = round(dbp_mmHg + (sbp_mmHg - dbp_mmHg) / 3.0, 1) if sbp_mmHg > 0 else 0.0
    calc_shock_index = round(hr_bpm / sbp_mmHg, 2) if sbp_mmHg > 0 else 0.0
    calc_pf_ratio = round(pao2_mmHg / (fio2_pct / 100.0), 1) if fio2_pct > 0 else 0.0
    calc_sf_ratio = round((spo2_pct / fio2_pct) * 100.0, 1) if fio2_pct > 0 else 0.0
    calc_rox_index = round((spo2_pct / fio2_pct) / (rr_min if rr_min > 0 else 1.0), 2) if fio2_pct > 0 else 0.0
    
    # Alveolar-Arterial (A-a) Gradient = [ (FiO2/100) * (760 - 47) - (PaCO2 / 0.8) ] - PaO2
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
    
    # eGFR CKD-EPI 2021 Race-Free Equation
    scr_mgdl = scr_val_umol / 88.4 if scr_val_umol > 0 else 1.13
    kappa = 0.7 if is_female else 0.9
    alpha = -0.241 if is_female else -0.302
    gender_mult = 1.012 if is_female else 1.0
    scr_k = scr_mgdl / kappa
    min_scr = min(scr_k, 1.0)
    max_scr = max(scr_k, 1.0)
    calc_egfr_ckdepi = round(142.0 * (min_scr ** alpha) * (max_scr ** -1.200) * (0.9938 ** pt_age_val) * gender_mult, 1)

    st.markdown("##### 📊 Live Auto-Calculated Haemodynamic & Critical Care Parameters")
    m_col1, m_col2, m_col3, m_col4, m_col5, m_col6 = st.columns(6)
    with m_col1:
        st.metric("Calculated MAP", f"{calc_map} mmHg", delta=f"≥ {target_map} mmHg Target Met" if calc_map >= target_map else f"Below Target ({target_map} mmHg)", delta_color="normal" if calc_map >= target_map else "inverse")
    with m_col2:
        st.metric("Shock Index", f"{calc_shock_index}", delta="Normal (<0.7)" if calc_shock_index < 0.7 else "Elevated (Shock Risk)", delta_color="normal" if calc_shock_index < 0.7 else "inverse")
    with m_col3:
        st.metric("P/F Ratio", f"{calc_pf_ratio}", delta="≥ 300 Normal" if calc_pf_ratio >= 300 else "< 300 ARDS/Hypoxemia", delta_color="normal" if calc_pf_ratio >= 300 else "inverse")
    with m_col4:
        st.metric("A-a Gradient", f"{calc_aa_gradient} mmHg", delta="< 15 Normal" if calc_aa_gradient <= 15 else "> 15 Elevated", delta_color="normal" if calc_aa_gradient <= 15 else "inverse")
    with m_col5:
        st.metric("ROX Index", f"{calc_rox_index}", delta="≥ 4.88 Safe" if calc_rox_index >= 4.88 else "< 4.88 Intubation Risk", delta_color="normal" if calc_rox_index >= 4.88 else "inverse")
    with m_col6:
        st.metric("eGFR CKD-EPI", f"{calc_egfr_ckdepi}", delta=f"CrCl: {calc_crcl} mL/min", delta_color="normal" if calc_egfr_ckdepi >= 60 else "inverse")

    st.markdown("---")

    # Section 3: Daily Ward Round Progression Notes & Dynamic Reviews
    st.subheader("📅 Daily Ward Round Progression & Management Plan")
    st.caption("⚡ Record daily ward round notes with individual dates. Download individual daily notes below OR compile them collectively into the final summary!")

    def _on_click_copy_live(text_key):
        active_prob_str = _get_active_problem_list_summary(st.session_state)
        live_hr = st.session_state.get('num_hr_bpm', 90)
        live_sbp = st.session_state.get('num_sbp_mmHg', 120)
        live_dbp = st.session_state.get('num_dbp_mmHg', 80)
        live_rr = st.session_state.get('num_rr_min', 18)
        live_spo2 = st.session_state.get('num_spo2_pct', 98)
        live_fio2 = st.session_state.get('num_fio2_pct', 21)
        live_pao2 = st.session_state.get('num_pao2_mmHg', 80.0)
        live_paco2 = st.session_state.get('num_paco2_mmHg', 40.0)
        live_target_m = st.session_state.get('num_target_map', 65.0)

        # GCS & LOC
        live_gcs_loc = st.session_state.get('sel_gcs_loc', 'Active / Alert')
        live_gcs_num = st.session_state.get('num_gcs_score', 15)
        gcs_str = f"GCS {live_gcs_num}/15 ({live_gcs_loc})"

        # Calculated
        l_map = round(live_dbp + (live_sbp - live_dbp) / 3.0, 1) if live_sbp > 0 else 0.0
        l_si = round(live_hr / live_sbp, 2) if live_sbp > 0 else 0.0
        l_pf = round(live_pao2 / (live_fio2 / 100.0), 1) if live_fio2 > 0 else 0.0
        l_sf = round((live_spo2 / live_fio2) * 100.0, 1) if live_fio2 > 0 else 0.0
        l_rox = round((live_spo2 / live_fio2) / (live_rr if live_rr > 0 else 1.0), 2) if live_fio2 > 0 else 0.0
        l_pA = (live_fio2 / 100.0) * (760.0 - 47.0) - (live_paco2 / 0.8)
        l_aa = round(l_pA - live_pao2, 1)

        # VExUS & POCUS
        live_pocus_h = st.session_state.get('txt_pocus_heart', '')
        live_pocus_l = st.session_state.get('txt_pocus_lung', '')
        live_ivc_d = st.session_state.get('num_ivc_diam', 1.8)
        live_lus = st.session_state.get('num_lus_score', 2)
        live_plr = st.session_state.get('sel_plr_resp', 'Not Tested')
        
        live_vexus = st.session_state.get('sel_vexus_grade', 'None / Normal (Grade 0)')
        v_grade_str = live_vexus.split('(')[-1].replace(')', '') if '(' in live_vexus else live_vexus
        
        vti_pre = st.session_state.get('num_vti_pre', 18.0)
        vti_post = st.session_state.get('num_vti_post', 21.0)
        vti_delta = round(((vti_post - vti_pre) / vti_pre) * 100.0, 1) if vti_pre > 0 else 0.0
        live_plr_com = st.session_state.get('sel_plr_comment', 'Fluid Tolerant')
            
        pocus_summary_str = f"Cardiac: {live_pocus_h or 'EF normal'} | LUS: {live_lus}/36 ({live_pocus_l or 'A-lines'}) | IVC: {live_ivc_d}cm [{v_grade_str}] | VTI Δ: {vti_delta}% ({live_plr_com})"

        # Inotropes
        live_ino_list = st.session_state.get('mult_inotropes_ward', [])
        live_ino_rem = st.session_state.get('txt_inotropes_remarks', '')
        ino_summary_str = ", ".join(live_ino_list) if live_ino_list else "Nil"
        if live_ino_rem: ino_summary_str += f" ({live_ino_rem})"

        # O2
        live_o2_mod = st.session_state.get('sel_max_o2', 'Room Air')
        live_o2_fio2 = st.session_state.get('txt_max_fio2', '21')
        o2_summary_str = f"{live_o2_mod} (FiO2 {live_o2_fio2}%)"

        # Meds
        meds_summary_str = _get_active_inpatient_meds_summary(st.session_state)

        # Ix, DXT, Ketone, Fluid Target, IVD
        live_ecg = st.session_state.get('txt_ecg_findings', '') or st.session_state.get('txt_ecg', '')
        live_cxr = st.session_state.get('txt_cxr_findings', '') or st.session_state.get('txt_cxr', '')
        live_dxt = st.session_state.get('txt_dxt', '')
        live_ketone = st.session_state.get('txt_ketone', '')
        live_ftarget = st.session_state.get('txt_fluid_target', '')
        live_ivd = st.session_state.get('txt_ivd', '')
        
        ix_parts = [f"ECG: {live_ecg or 'Normal'}", f"CXR: {live_cxr or 'Clear'}"]
        if live_dxt: ix_parts.append(f"DXT: {live_dxt} mmol/L")
        if live_ketone: ix_parts.append(f"Ketone: {live_ketone} mmol/L")
        if live_ftarget: ix_parts.append(f"Fluid Target: {live_ftarget}")
        if live_ivd: ix_parts.append(f"IVD: {live_ivd}")
        ix_summary_str = " | ".join(ix_parts)

        # Resus
        live_resus_list = st.session_state.get('sel_resus_status', ['Full Code'])
        live_resus = ", ".join(live_resus_list) if isinstance(live_resus_list, list) else str(live_resus_list)

        m_stat = "Target Met" if l_map >= live_target_m else f"Below Target ({live_target_m})"

        st.session_state[text_key] = (
            f"• 1. Problem List: {active_prob_str}\n"
            f"• 2. VS & MAP: HR {live_hr} bpm, BP {live_sbp}/{live_dbp} mmHg (MAP {l_map} mmHg [{m_stat}], Shock Index {l_si}), RR {live_rr}/min, SpO2 {live_spo2}% (FiO2 {live_fio2}%, P/F {l_pf}, ROX {l_rox})\n"
            f"• 3. Pt Gen & LOC: {gcs_str}, Periphery: {st.session_state.get('sel_periphery_status', 'Warm')}, CRT {st.session_state.get('num_crt_sec', 2.0)}s, Lactate {st.session_state.get('num_serum_lactate', 1.2)} mmol/L\n"
            f"• 4. POCUS: {pocus_summary_str}\n"
            f"• 5. Inotropes: {ino_summary_str}\n"
            f"• 6. Oxygen Therapy: {o2_summary_str}\n"
            f"• 7. IV & Oral Meds: {meds_summary_str}\n"
            f"• 8. Ix Reviewed: {ix_summary_str} | A-a Grad: {l_aa} mmHg\n"
            f"• 9. Family & Plan: Resus Code: {live_resus} | Plan: Continue current management, monitor progress"
        )

    def _render_day_block(day_label, date_key, text_key, prefix_key):
        dt_val = st.date_input(f"{day_label} Date", value=None, format="DD/MM/YYYY", key=date_key)
        date_str = dt_val.strftime("%d/%m/%Y") if dt_val else ""

        st.button(
        f"⚡ Copy Live Patient Status into {day_label} Note",
        key=f"btn_copy_live_{prefix_key}",
        on_click=_on_click_copy_live,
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
            st.markdown("---")

    col_btn1, col_btn2 = st.columns(2)
    with col_btn1:
        if st.button("➕ Add Follow-Up Ward Review Note", key="btn_add_fu_review", use_container_width=True):
            st.session_state["followup_review_count"] += 1
            st.rerun()

    txt_wr_overall = st.text_area(
        "Overall Ward Round Management Summary & Active Issues",
        value=st.session_state.get("txt_wr_overall", ""),
        key="txt_wr_overall",
        height=140,
        placeholder="e.g. Active issues: 1. Resolved CAP (completed 5d Augmentin), 2. HFrEF optimized on SGLT2i & ACEi"
    )

    st.markdown("#### 📥 Individual & Collective Daily Ward Round Note Generator")
    st.caption("Generate and download individual daily ward round progress notes OR compile all days into a single report.")

    fu_day_labels = [f"Follow-Up Ward Review #{i}" for i in range(1, fu_count + 1)]
    all_export_options = ["Ward First Review"] + fu_day_labels + ["Predischarge Day Review", "ALL Reviews Combined"]

    sel_wr_day_export = st.selectbox(
        "Select Daily Ward Round to Preview / Export",
        all_export_options,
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
        r_title.font.size = Pt(13)
        p_hdr.add_run(f"Hospital Bukit Mertajam | {day_title} {f'({day_date_str})' if day_date_str else ''}\n")

        p_pt = wdoc.add_paragraph()
        vmo_hdr = f" | VMO: {st.session_state.get('txt_vmo_name', '') or st.session_state.get('txt_vmo_name_tab7', '')}" if (st.session_state.get('txt_vmo_name') or st.session_state.get('txt_vmo_name_tab7')) else ""
        p_pt.add_run(f"Patient: {patient_name} | RN/MRN: {rn_mrn} | Ward/Bed: {ward_bed} | Physician: {st.session_state.get('txt_rev_physician', 'Dr Carmen Koay Gaik Bee')}{vmo_hdr}\n").bold = True

        p_vit = wdoc.add_paragraph()
        p_vit.add_run("Bedside Haemodynamics & Critical Care Indices:\n").bold = True
        p_vit.add_run(f"• MAP: {calc_map} mmHg | Shock Index: {calc_shock_index} | P/F: {calc_pf_ratio} | A-a Grad: {calc_aa_gradient} mmHg\n")
        p_vit.add_run(f"• eGFR CKD-EPI: {calc_egfr_ckdepi} mL/min/1.73m² | CrCl: {calc_crcl} mL/min\n\n")

        p_plan = wdoc.add_paragraph()
        p_plan.add_run(f"Ward Round Progression Note & Management Plan:\n").bold = True
        p_plan.add_run(f"{day_content}\n\n")

        buf = io.BytesIO()
        wdoc.save(buf)
        return buf.getvalue()

    def generate_single_wr_pdf(day_title, day_date_str, day_content):
        if not globals().get("HAS_REPORTLAB", False):
            return b""
        pbuf = io.BytesIO()
        doc = SimpleDocTemplate(pbuf, pagesize=A4, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        story = []
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle('WRTitle', parent=styles['Heading1'], fontSize=13, leading=15, alignment=1, textColor=colors.HexColor('#1E3A8A'))
        body_style = ParagraphStyle('WRBody', parent=styles['Normal'], fontSize=9.5, leading=13, textColor=colors.HexColor('#1E293B'))

        story.append(Paragraph(f"<b>ACUTE INTERNAL MEDICINE — DAILY WARD ROUND PROGRESS NOTE</b>", title_style))
        story.append(Paragraph(f"Hospital Bukit Mertajam | {day_title} {f'({day_date_str})' if day_date_str else ''}", body_style))
        story.append(Spacer(1, 6))
        story.append(Paragraph(f"<b>Patient:</b> {patient_name} | <b>RN/MRN:</b> {rn_mrn} | <b>Physician:</b> {st.session_state.get('txt_rev_physician', 'Dr Carmen Koay Gaik Bee')}", body_style))
        story.append(Spacer(1, 6))
        story.append(Paragraph(f"<b>Bedside Vitals:</b> MAP {calc_map} mmHg, Shock Index {calc_shock_index}, P/F {calc_pf_ratio}, A-a {calc_aa_gradient} mmHg, eGFR {calc_egfr_ckdepi}", body_style))
        story.append(Spacer(1, 8))

        formatted_content = day_content.replace("\n", "<br/>")
        story.append(Paragraph(f"<b>Ward Round Note & Plan:</b><br/>{formatted_content}", body_style))

        doc.build(story)
        return pbuf.getvalue()

    col_wrd1, col_wrd2 = st.columns(2)
    with col_wrd1:
        if sel_wr_day_export == "ALL Reviews Combined":
            d_t, d_s = "ALL Days Combined", ""
        else:
            d_s, _ = review_map.get(sel_wr_day_export, ("", ""))
            d_t = sel_wr_day_export

        wr_doc_bytes = generate_single_wr_docx(d_t, d_s, wr_single_preview)
        st.download_button(
            f"📄 Download {sel_wr_day_export} Note (.docx)",
            data=wr_doc_bytes,
            file_name=f"Ward_Round_{sel_wr_day_export.replace(' ', '_')}_{rn_mrn}.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            use_container_width=True
        )

    with col_wrd2:
        wr_pdf_bytes = generate_single_wr_pdf(d_t, d_s, wr_single_preview)
        st.download_button(
            f"📑 Download {sel_wr_day_export} Note (.pdf)",
            data=wr_pdf_bytes,
            file_name=f"Ward_Round_{sel_wr_day_export.replace(' ', '_')}_{rn_mrn}.pdf",
            mime="application/pdf",
            use_container_width=True
        )


with tab5:
    st.header("4. Investigations & Diagnostic Trends")
    st.caption("5 Serial Timestamps across admission, ward progress, and predischarge.")

    st.subheader("1. Select 5 Serial Date Headers for Investigation Trend Tables")
    col_d1, col_d2, col_d3 = st.columns(3)
    with col_d1:
        dt_adm = st.date_input("Admission Date", value=None, format="DD/MM/YYYY", key="lbl_adm_date")
        date_adm_str = dt_adm.strftime("%d/%m/%Y") if dt_adm else "Admission"
    with col_d2:
        dt_m1 = st.date_input("Ward Day 1", value=None, format="DD/MM/YYYY", key="lbl_mid1_date")
        date_mid1_str = dt_m1.strftime("%d/%m/%Y") if dt_m1 else "Ward Day 1"
    with col_d3:
        dt_m2 = st.date_input("Ward Day 2", value=None, format="DD/MM/YYYY", key="lbl_mid2_date")
        date_mid2_str = dt_m2.strftime("%d/%m/%Y") if dt_m2 else "Ward Day 2"

    col_d4, col_d5 = st.columns(2)
    with col_d4:
        dt_m3 = st.date_input("Ward Day 3", value=None, format="DD/MM/YYYY", key="lbl_mid3_date")
        date_mid3_str = dt_m3.strftime("%d/%m/%Y") if dt_m3 else "Ward Day 3"
    with col_d5:
        dt_dis = st.date_input("Predischarge Date", value=None, format="DD/MM/YYYY", key="lbl_dis_date")
        date_dis_str = dt_dis.strftime("%d/%m/%Y") if dt_dis else "Predischarge"

    st.markdown("---")

    entry_mode = st.radio(
        "Select Layout for Your Device:",
        ["📱 Mobile Touch Grid (Scrollable Spreadsheet - Best for Phones)", "💻 Desktop Grid (Individual Columns)"],
        horizontal=True,
        key="lab_entry_mode"
    )

    # -------------------------------------------------------------
    # 🩸 SEPARATED TABLE 1: SERIAL ARTERIAL BLOOD GAS (ABG) FLOWSHEET
    # -------------------------------------------------------------
    st.subheader("🩸 Serial Arterial Blood Gas (ABG) Flowsheet (10-Column Table)")
    st.caption("⚡ Enter up to 10 serial ABG timestamps and values below (e.g. ABG #1 to ABG #10). Columns with data will automatically compile into your exports.")

    with st.expander("⏱️ Optional: Customize ABG Date/Time Headers (10 Columns)", expanded=False):
        st.markdown("**Draws #1 to #5:**")
        cabg1, cabg2, cabg3, cabg4, cabg5 = st.columns(5)
        with cabg1: abg_time_1 = st.text_input("ABG #1", value="ABG #1", key="txt_abg_time_1")
        with cabg2: abg_time_2 = st.text_input("ABG #2", value="ABG #2", key="txt_abg_time_2")
        with cabg3: abg_time_3 = st.text_input("ABG #3", value="ABG #3", key="txt_abg_time_3")
        with cabg4: abg_time_4 = st.text_input("ABG #4", value="ABG #4", key="txt_abg_time_4")
        with cabg5: abg_time_5 = st.text_input("ABG #5", value="ABG #5", key="txt_abg_time_5")

        st.markdown("**Draws #6 to #10:**")
        cabg6, cabg7, cabg8, cabg9, cabg10 = st.columns(5)
        with cabg6: abg_time_6 = st.text_input("ABG #6", value="ABG #6", key="txt_abg_time_6")
        with cabg7: abg_time_7 = st.text_input("ABG #7", value="ABG #7", key="txt_abg_time_7")
        with cabg8: abg_time_8 = st.text_input("ABG #8", value="ABG #8", key="txt_abg_time_8")
        with cabg9: abg_time_9 = st.text_input("ABG #9", value="ABG #9", key="txt_abg_time_9")
        with cabg10: abg_time_10 = st.text_input("ABG #10", value="ABG #10", key="txt_abg_time_10")

    abg_times = [
        st.session_state.get("txt_abg_time_1", "ABG #1") or "ABG #1",
        st.session_state.get("txt_abg_time_2", "ABG #2") or "ABG #2",
        st.session_state.get("txt_abg_time_3", "ABG #3") or "ABG #3",
        st.session_state.get("txt_abg_time_4", "ABG #4") or "ABG #4",
        st.session_state.get("txt_abg_time_5", "ABG #5") or "ABG #5",
        st.session_state.get("txt_abg_time_6", "ABG #6") or "ABG #6",
        st.session_state.get("txt_abg_time_7", "ABG #7") or "ABG #7",
        st.session_state.get("txt_abg_time_8", "ABG #8") or "ABG #8",
        st.session_state.get("txt_abg_time_9", "ABG #9") or "ABG #9",
        st.session_state.get("txt_abg_time_10", "ABG #10") or "ABG #10",
    ]
    abg_time_1, abg_time_2, abg_time_3, abg_time_4, abg_time_5, abg_time_6, abg_time_7, abg_time_8, abg_time_9, abg_time_10 = abg_times

    abg_params = [
        ("FiO2 (%)", "txt_abg_fio2"),
        ("pH", "txt_abg_ph"),
        ("PaO2 (mmHg)", "txt_abg_pao2"),
        ("PaCO2 (mmHg)", "txt_abg_paco2"),
        ("HCO3- (mmol/L)", "txt_abg_hco3"),
        ("BE (Base Excess)", "txt_abg_be"),
        ("Lactate (mmol/L)", "txt_abg_lac")
    ]

    abg_inputs = {}

    if entry_mode == "📱 Mobile Touch Grid (Scrollable Spreadsheet - Best for Phones)":
        st.caption("💡 Tip: Enter ABG parameter values across 10 columns for each draw.")
        abg_grid_data = []
        for label, _ in abg_params:
            row_dict = {"Parameter": label}
            for t_lbl in abg_times:
                row_dict[t_lbl] = ""
            abg_grid_data.append(row_dict)
            
        if pd is not None:
            df_abg_template = pd.DataFrame(abg_grid_data)
            edited_abg_df = st.data_editor(
                df_abg_template,
                num_rows="dynamic",
                use_container_width=True,
                key="mob_editor_abg"
            )
            for idx, row in edited_abg_df.iterrows():
                p_name = str(row.get("Parameter", "")).strip()
                vals = []
                for t_lbl in abg_times:
                    v = str(row.get(t_lbl, "")) if row.get(t_lbl) is not None else ""
                    vals.append(v)
                if p_name:
                    abg_inputs[p_name] = tuple(vals)

    if not abg_inputs or entry_mode == "💻 Desktop Grid (Individual Columns)":
        for label, key_prefix in abg_params:
            st.markdown(f"**{label}**")
            st.caption("Draws #1 to #5:")
            c1, c2, c3, c4, c5 = st.columns(5)
            v1 = c1.text_input(f"{label} ({abg_time_1})", value="", key=f"{key_prefix}_1", label_visibility="collapsed")
            v2 = c2.text_input(f"{label} ({abg_time_2})", value="", key=f"{key_prefix}_2", label_visibility="collapsed")
            v3 = c3.text_input(f"{label} ({abg_time_3})", value="", key=f"{key_prefix}_3", label_visibility="collapsed")
            v4 = c4.text_input(f"{label} ({abg_time_4})", value="", key=f"{key_prefix}_4", label_visibility="collapsed")
            v5 = c5.text_input(f"{label} ({abg_time_5})", value="", key=f"{key_prefix}_5", label_visibility="collapsed")
            
            st.caption("Draws #6 to #10:")
            c6, c7, c8, c9, c10 = st.columns(5)
            v6 = c6.text_input(f"{label} ({abg_time_6})", value="", key=f"{key_prefix}_6", label_visibility="collapsed")
            v7 = c7.text_input(f"{label} ({abg_time_7})", value="", key=f"{key_prefix}_7", label_visibility="collapsed")
            v8 = c8.text_input(f"{label} ({abg_time_8})", value="", key=f"{key_prefix}_8", label_visibility="collapsed")
            v9 = c9.text_input(f"{label} ({abg_time_9})", value="", key=f"{key_prefix}_10", label_visibility="collapsed")
            v10 = c10.text_input(f"{label} ({abg_time_10})", value="", key=f"{key_prefix}_10_custom", label_visibility="collapsed")
            
            abg_inputs[label] = (v1, v2, v3, v4, v5, v6, v7, v8, v9, v10)

    st.markdown("---")

    # -------------------------------------------------------------
    # 🧪 SEPARATED TABLE 2: MAIN LABORATORY INVESTIGATIONS
    # -------------------------------------------------------------
    st.subheader("🧪 Main Laboratory Investigations Trend Table (Separated Table)")
    st.caption("5 Serial Date Columns: Admission → Ward Day 1 → Ward Day 2 → Ward Day 3 → Predischarge Date")

    lab_params = [
        ("Hb", "g/dL"),
        ("Hct", "%"),
        ("Wcc", "x10^9/L"),
        ("Lymp", "% / count"),
        ("Plt", "x10^9/L"),
        ("Urea", "mmol/L"),
        ("Creat", "umol/L"),
        ("Na", "mmol/L"),
        ("K", "mmol/L"),
        ("Cl", "mmol/L"),
        ("Mg", "mmol/L"),
        ("PO4", "mmol/L"),
        ("Ca / Alb-Ca", "mmol/L"),
        ("ALT", "U/L"),
        ("AST", "U/L"),
        ("Bilirubin", "umol/L"),
        ("Alk Phos", "U/L"),
        ("Albumin", "g/L"),
        ("Coag", "PT/aPTT/INR"),
        ("CRP", "mg/L"),
        ("Troponin", "ng/L"),
        ("NT-proBNP", "pg/mL"),
        ("Lactate", "mmol/L"),
        ("Procalcitonin / D-Dimer", "ng/mL"),
        ("Other Ix #1", "Custom"),
        ("Other Ix #2", "Custom"),
        ("Other Ix #3", "Custom"),
        ("Other Ix #4", "Custom"),
        ("Other Ix #5", "Custom")
    ]

    lab_inputs = {}

    if entry_mode == "📱 Mobile Touch Grid (Scrollable Spreadsheet - Best for Phones)":
        st.caption("💡 Tip: Enter serial values across columns for each lab parameter.")
        grid_data = []
        for item in lab_params:
            p, u = _get_p_u(item)
            grid_data.append({
                "Parameter": p,
                "Unit": u,
                date_adm_str: "",
                date_mid1_str: "",
                date_mid2_str: "",
                date_mid3_str: "",
                date_dis_str: ""
            })
        
        if pd is not None:
            df_template = pd.DataFrame(grid_data)
            edited_df = st.data_editor(
                df_template,
                num_rows="dynamic",
                use_container_width=True,
                key="mob_editor_labs"
            )
            
            for idx, row in edited_df.iterrows():
                p_name = str(row.get("Parameter", "")).strip()
                p_unit = str(row.get("Unit", "")).strip()
                v1 = str(row.get(date_adm_str, "")) if row.get(date_adm_str) is not None else ""
                v2 = str(row.get(date_mid1_str, "")) if row.get(date_mid1_str) is not None else ""
                v3 = str(row.get(date_mid2_str, "")) if row.get(date_mid2_str) is not None else ""
                v4 = str(row.get(date_mid3_str, "")) if row.get(date_mid3_str) is not None else ""
                v5 = str(row.get(date_dis_str, "")) if row.get(date_dis_str) is not None else ""
                if p_name:
                    lab_inputs[p_name] = (p_name, p_unit, v1, v2, v3, v4, v5)
        else:
            st.warning("Pandas is required for spreadsheet view. Reverting to desktop grid view below.")

    if not lab_inputs or entry_mode == "💻 Desktop Grid (Individual Columns)":
        for item in lab_params:
            p, u = _get_p_u(item)
            st.markdown(f"**{p}** ({u})")
            c1, c2, c3, c4, c5 = st.columns(5)
            v1 = c1.text_input(f"{p} ({date_adm_str})", value="", key=f"sel_{p.lower().replace('/', '_').replace(' ', '_').replace('-', '_')}_d1", label_visibility="collapsed")
            v2 = c2.text_input(f"{p} ({date_mid1_str})", value="", key=f"sel_{p.lower().replace('/', '_').replace(' ', '_').replace('-', '_')}_d2", label_visibility="collapsed")
            v3 = c3.text_input(f"{p} ({date_mid2_str})", value="", key=f"sel_{p.lower().replace('/', '_').replace(' ', '_').replace('-', '_')}_d3", label_visibility="collapsed")
            v4 = c4.text_input(f"{p} ({date_mid3_str})", value="", key=f"sel_{p.lower().replace('/', '_').replace(' ', '_').replace('-', '_')}_d4", label_visibility="collapsed")
            v5 = c5.text_input(f"{p} ({date_dis_str})", value="", key=f"sel_{p.lower().replace('/', '_').replace(' ', '_').replace('-', '_')}_d5", label_visibility="collapsed")
            lab_inputs[p] = (p, u, v1, v2, v3, v4, v5)

    st.markdown("---")
    st.markdown("#### 🔬 Other Investigations & Custom Lab Parameters (Other Ix)")
    st.caption("Type any additional investigation name and unit below (e.g. Serum Amylase U/L, HbA1c %, TSH, Blood Culture) to track serial values across the 5 date columns:")

    for c_i in range(1, 6):
        c_label_col, c_vals_col = st.columns([1.5, 3.5])
        with c_label_col:
            c_ix_lbl = st.text_input(f"Other Ix #{c_i} Name & Unit", value="", key=f"txt_custom_ix_lbl_{c_i}", placeholder=f"e.g. Serum Amylase (U/L)")
        with c_vals_col:
            if c_ix_lbl.strip():
                c1, c2, c3, c4, c5 = st.columns(5)
                cv1 = c1.text_input(f"{c_ix_lbl} ({date_adm_str})", value="", key=f"txt_custom_ix_v1_{c_i}", label_visibility="collapsed")
                cv2 = c2.text_input(f"{c_ix_lbl} ({date_mid1_str})", value="", key=f"txt_custom_ix_v2_{c_i}", label_visibility="collapsed")
                cv3 = c3.text_input(f"{c_ix_lbl} ({date_mid2_str})", value="", key=f"txt_custom_ix_v3_{c_i}", label_visibility="collapsed")
                cv4 = c4.text_input(f"{c_ix_lbl} ({date_mid3_str})", value="", key=f"txt_custom_ix_v4_{c_i}", label_visibility="collapsed")
                cv5 = c5.text_input(f"{c_ix_lbl} ({date_dis_str})", value="", key=f"txt_custom_ix_v5_{c_i}", label_visibility="collapsed")
                if cv1 or cv2 or cv3 or cv4 or cv5:
                    lab_inputs[c_ix_lbl.strip()] = (c_ix_lbl.strip(), "Custom", cv1, cv2, cv3, cv4, cv5)
with tab6:
    st.header("5. Discharge Medication Regimen & Medication Reconciliation")

    st.subheader("💊 Pre-Admission / Home Medications Reconciliation")
    st.caption("Record patient's home medications prior to admission and specify their status and clinical reason.")

    home_meds_list = []
    continued_home_meds = []
    withheld_home_meds = []

    hm_statuses = [
        "Continue in ward and discharge",
        "Withheld and restart on discharge",
        "Withheld and KIV discharge later",
        "Off",
        "Reduce",
        "Increase"
    ]

    col_hm1, col_hm2 = st.columns(2)
    with col_hm1:
        # 1. Perindopril
        chk_hm_perin = st.checkbox("Perindopril", key="chk_hm_perin")
        if chk_hm_perin:
            c_d, c_s = st.columns([2, 1])
            hm_perin_dose = c_d.selectbox("Dose", ["4 mg OD", "2 mg OD", "6 mg OD", "8 mg OD"], key="sel_hm_perin_dose")
            hm_perin_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_perin_stat")
            hm_perin_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_perin_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Perindopril {hm_perin_dose}"
            entry_str = f"• {med_name} — [{hm_perin_stat}]" + (f" (Reason: {hm_perin_reason})" if hm_perin_reason else "")
            home_meds_list.append(entry_str)
            if hm_perin_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_perin_stat, hm_perin_reason))
            else:
                withheld_home_meds.append((med_name, hm_perin_stat, hm_perin_reason))

        # 2. Entresto (Sacubitril / Valsartan)
        chk_hm_entresto = st.checkbox("Entresto (Sacubitril / Valsartan)", key="chk_hm_entresto")
        if chk_hm_entresto:
            c_d, c_s = st.columns([2, 1])
            hm_entresto_dose = c_d.selectbox("Dose", ["50 mg BD", "25 mg BD", "100 mg BD", "150 mg BD", "200 mg BD"], key="sel_hm_entresto_dose")
            hm_entresto_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_entresto_stat")
            hm_entresto_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_entresto_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Entresto (Sacubitril/Valsartan) {hm_entresto_dose}"
            entry_str = f"• {med_name} — [{hm_entresto_stat}]" + (f" (Reason: {hm_entresto_reason})" if hm_entresto_reason else "")
            home_meds_list.append(entry_str)
            if hm_entresto_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_entresto_stat, hm_entresto_reason))
            else:
                withheld_home_meds.append((med_name, hm_entresto_stat, hm_entresto_reason))

        # 3. Empagliflozin
        chk_hm_empa = st.checkbox("Empagliflozin", key="chk_hm_empa")
        if chk_hm_empa:
            c_d, c_s = st.columns([2, 1])
            hm_empa_dose = c_d.selectbox("Dose", ["10 mg OD", "12.5 mg OD", "25 mg OD"], key="sel_hm_empa_dose")
            hm_empa_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_empa_stat")
            hm_empa_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_empa_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Empagliflozin {hm_empa_dose}"
            entry_str = f"• {med_name} — [{hm_empa_stat}]" + (f" (Reason: {hm_empa_reason})" if hm_empa_reason else "")
            home_meds_list.append(entry_str)
            if hm_empa_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_empa_stat, hm_empa_reason))
            else:
                withheld_home_meds.append((med_name, hm_empa_stat, hm_empa_reason))

        # 4. Dapagliflozin
        chk_hm_dapa = st.checkbox("Dapagliflozin", key="chk_hm_dapa")
        if chk_hm_dapa:
            c_d, c_s = st.columns([2, 1])
            hm_dapa_dose = c_d.selectbox("Dose", ["10 mg OD"], key="sel_hm_dapa_dose")
            hm_dapa_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_dapa_stat")
            hm_dapa_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_dapa_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Dapagliflozin {hm_dapa_dose}"
            entry_str = f"• {med_name} — [{hm_dapa_stat}]" + (f" (Reason: {hm_dapa_reason})" if hm_dapa_reason else "")
            home_meds_list.append(entry_str)
            if hm_dapa_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_dapa_stat, hm_dapa_reason))
            else:
                withheld_home_meds.append((med_name, hm_dapa_stat, hm_dapa_reason))

        # 5. Atorvastatin
        chk_hm_atorva = st.checkbox("Atorvastatin", key="chk_hm_atorva")
        if chk_hm_atorva:
            c_d, c_s = st.columns([2, 1])
            hm_atorva_dose = c_d.selectbox("Dose", ["40 mg OD", "10 mg OD", "20 mg OD", "80 mg OD"], key="sel_hm_atorva_dose")
            hm_atorva_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_atorva_stat")
            hm_atorva_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_atorva_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Atorvastatin {hm_atorva_dose}"
            entry_str = f"• {med_name} — [{hm_atorva_stat}]" + (f" (Reason: {hm_atorva_reason})" if hm_atorva_reason else "")
            home_meds_list.append(entry_str)
            if hm_atorva_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_atorva_stat, hm_atorva_reason))
            else:
                withheld_home_meds.append((med_name, hm_atorva_stat, hm_atorva_reason))

        # 6. Metformin
        chk_hm_metformin = st.checkbox("Metformin", key="chk_hm_metformin")
        if chk_hm_metformin:
            c_d, c_s = st.columns([2, 1])
            hm_metformin_dose = c_d.selectbox("Dose", ["500 mg BD", "1 g BD", "500 mg TDS", "850 mg BD", "1 g TDS", "500 mg OD", "1 g OD"], key="sel_hm_metformin_dose")
            hm_metformin_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_metformin_stat")
            hm_metformin_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_metformin_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Metformin {hm_metformin_dose}"
            entry_str = f"• {med_name} — [{hm_metformin_stat}]" + (f" (Reason: {hm_metformin_reason})" if hm_metformin_reason else "")
            home_meds_list.append(entry_str)
            if hm_metformin_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_metformin_stat, hm_metformin_reason))
            else:
                withheld_home_meds.append((med_name, hm_metformin_stat, hm_metformin_reason))

        # 7. SC Insulin
        chk_hm_ins = st.checkbox("Subcutaneous Insulin", key="chk_hm_ins")
        if chk_hm_ins:
            st.caption("Configure Subcutaneous Insulin Regimen (Supports Dual / Basal-Bolus combination):")
            ins_types_options = ["SC Actrapid", "SC NovoRapid", "SC Insulatard", "SC Mixtard", "SC Glargine / Lantus", "SC Humalog", "SC Levemir"]
            ins_freq_options = ["TDS", "BD", "ON", "OD", "QID"]
            
            c_reg1, c_d1, c_f1 = st.columns([1.5, 1, 1])
            hm_ins_t1 = c_reg1.selectbox("Type #1", ins_types_options, index=0, key="sel_hm_ins_t1")
            hm_ins_d1 = c_d1.text_input("Dose #1", value="8u", key="txt_hm_ins_d1")
            hm_ins_f1 = c_f1.selectbox("Freq #1", ins_freq_options, index=0, key="sel_hm_ins_f1")
            
            c_reg2, c_d2, c_f2 = st.columns([1.5, 1, 1])
            hm_ins_t2 = c_reg2.selectbox("Type #2 (Optional)", ["None"] + ins_types_options, index=3, key="sel_hm_ins_t2")
            hm_ins_d2 = c_d2.text_input("Dose #2", value="10u" if hm_ins_t2 != "None" else "", key="txt_hm_ins_d2")
            hm_ins_f2 = c_f2.selectbox("Freq #2", ins_freq_options, index=2, key="sel_hm_ins_f2")
            
            c_s, c_r = st.columns([1.5, 2.5])
            hm_ins_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_ins_stat")
            hm_ins_reason = c_r.text_input("Reason for Status Change / Notes", value="", key="txt_hm_ins_reason", placeholder="e.g. Dose adjusted for glycemic control")
            
            m_str = f"{hm_ins_t1} {hm_ins_d1} {hm_ins_f1}"
            if hm_ins_t2 and hm_ins_t2 != "None" and hm_ins_d2.strip():
                m_str += f" + {hm_ins_t2} {hm_ins_d2} {hm_ins_f2}"
            med_name = f"SC Insulin ({m_str})"
            entry_str = f"• {med_name} — [{hm_ins_stat}]" + (f" (Reason: {hm_ins_reason})" if hm_ins_reason else "")
            home_meds_list.append(entry_str)
            if hm_ins_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_ins_stat, hm_ins_reason))
            else:
                withheld_home_meds.append((med_name, hm_ins_stat, hm_ins_reason))

        # 8. Gliclazide MR
        chk_hm_glic_mr = st.checkbox("Gliclazide MR", key="chk_hm_glic_mr")
        if chk_hm_glic_mr:
            c_d, c_s = st.columns([2, 1])
            hm_glic_mr_dose = c_d.selectbox("Dose", ["30 mg OD", "60 mg OD", "90 mg OD", "120 mg OD"], key="sel_hm_glic_mr_dose")
            hm_glic_mr_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_glic_mr_stat")
            hm_glic_mr_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_glic_mr_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Gliclazide MR {hm_glic_mr_dose}"
            entry_str = f"• {med_name} — [{hm_glic_mr_stat}]" + (f" (Reason: {hm_glic_mr_reason})" if hm_glic_mr_reason else "")
            home_meds_list.append(entry_str)
            if hm_glic_mr_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_glic_mr_stat, hm_glic_mr_reason))
            else:
                withheld_home_meds.append((med_name, hm_glic_mr_stat, hm_glic_mr_reason))

    with col_hm2:
        # 9. Gliclazide (Standard)
        chk_hm_glic_std = st.checkbox("Gliclazide (Standard)", key="chk_hm_glic_std")
        if chk_hm_glic_std:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_glic_std_dose = c_d.selectbox("Dose", ["40 mg", "80 mg", "120 mg", "160 mg"], key="sel_hm_glic_std_dose")
            hm_glic_std_freq = c_f.selectbox("Freq", ["OD", "BD"], key="sel_hm_glic_std_freq")
            hm_glic_std_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_glic_std_stat")
            hm_glic_std_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_glic_std_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Gliclazide {hm_glic_std_dose} {hm_glic_std_freq}"
            entry_str = f"• {med_name} — [{hm_glic_std_stat}]" + (f" (Reason: {hm_glic_std_reason})" if hm_glic_std_reason else "")
            home_meds_list.append(entry_str)
            if hm_glic_std_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_glic_std_stat, hm_glic_std_reason))
            else:
                withheld_home_meds.append((med_name, hm_glic_std_stat, hm_glic_std_reason))

        # 10. Glyprin (Aspirin)
        chk_hm_glyprin = st.checkbox("Glyprin (Aspirin)", key="chk_hm_glyprin")
        if chk_hm_glyprin:
            c_d, c_s = st.columns([2, 1])
            hm_glyprin_dose = c_d.selectbox("Dose", ["100 mg OD"], key="sel_hm_glyprin_dose")
            hm_glyprin_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_glyprin_stat")
            hm_glyprin_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_glyprin_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Glyprin (Aspirin) {hm_glyprin_dose}"
            entry_str = f"• {med_name} — [{hm_glyprin_stat}]" + (f" (Reason: {hm_glyprin_reason})" if hm_glyprin_reason else "")
            home_meds_list.append(entry_str)
            if hm_glyprin_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_glyprin_stat, hm_glyprin_reason))
            else:
                withheld_home_meds.append((med_name, hm_glyprin_stat, hm_glyprin_reason))

        # 11. Spironolactone
        chk_hm_spiro = st.checkbox("Spironolactone", key="chk_hm_spiro")
        if chk_hm_spiro:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_spiro_dose = c_d.selectbox("Dose", ["25 mg", "12.5 mg", "37.5 mg", "50 mg", "75 mg", "100 mg"], key="sel_hm_spiro_dose")
            hm_spiro_freq = c_f.selectbox("Freq", ["OD", "BD"], key="sel_hm_spiro_freq")
            hm_spiro_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_spiro_stat")
            hm_spiro_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_spiro_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Spironolactone {hm_spiro_dose} {hm_spiro_freq}"
            entry_str = f"• {med_name} — [{hm_spiro_stat}]" + (f" (Reason: {hm_spiro_reason})" if hm_spiro_reason else "")
            home_meds_list.append(entry_str)
            if hm_spiro_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_spiro_stat, hm_spiro_reason))
            else:
                withheld_home_meds.append((med_name, hm_spiro_stat, hm_spiro_reason))

        # 12. Frusemide
        chk_hm_fruse = st.checkbox("Frusemide", key="chk_hm_fruse")
        if chk_hm_fruse:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_fruse_dose = c_d.selectbox("Dose", ["40 mg", "20 mg", "60 mg", "80 mg"], key="sel_hm_fruse_dose")
            hm_fruse_freq = c_f.selectbox("Freq", ["OD", "BD", "TDS", "QID"], key="sel_hm_fruse_freq")
            hm_fruse_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_fruse_stat")
            hm_fruse_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_fruse_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Frusemide {hm_fruse_dose} {hm_fruse_freq}"
            entry_str = f"• {med_name} — [{hm_fruse_stat}]" + (f" (Reason: {hm_fruse_reason})" if hm_fruse_reason else "")
            home_meds_list.append(entry_str)
            if hm_fruse_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_fruse_stat, hm_fruse_reason))
            else:
                withheld_home_meds.append((med_name, hm_fruse_stat, hm_fruse_reason))

        # 13. Amlodipine
        chk_hm_amlo = st.checkbox("Amlodipine", key="chk_hm_amlo")
        if chk_hm_amlo:
            c_d, c_s = st.columns([2, 1])
            hm_amlo_dose = c_d.selectbox("Dose", ["10 mg OD", "5 mg OD"], key="sel_hm_amlo_dose")
            hm_amlo_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_amlo_stat")
            hm_amlo_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_amlo_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Amlodipine {hm_amlo_dose}"
            entry_str = f"• {med_name} — [{hm_amlo_stat}]" + (f" (Reason: {hm_amlo_reason})" if hm_amlo_reason else "")
            home_meds_list.append(entry_str)
            if hm_amlo_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_amlo_stat, hm_amlo_reason))
            else:
                withheld_home_meds.append((med_name, hm_amlo_stat, hm_amlo_reason))

        # 14. Felodipine
        chk_hm_felodipine = st.checkbox("Felodipine", key="chk_hm_felodipine")
        if chk_hm_felodipine:
            c_d, c_f, c_s = st.columns([1, 1, 1])
            hm_felod_dose = c_d.selectbox("Dose", ["5 mg", "10 mg"], key="sel_hm_felod_dose")
            hm_felod_freq = c_f.selectbox("Freq", ["OD", "BD"], key="sel_hm_felod_freq")
            hm_felod_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_felod_stat")
            hm_felod_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_felod_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Felodipine {hm_felod_dose} {hm_felod_freq}"
            entry_str = f"• {med_name} — [{hm_felod_stat}]" + (f" (Reason: {hm_felod_reason})" if hm_felod_reason else "")
            home_meds_list.append(entry_str)
            if hm_felod_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_felod_stat, hm_felod_reason))
            else:
                withheld_home_meds.append((med_name, hm_felod_stat, hm_felod_reason))

        # 15. Bisoprolol
        chk_hm_biso = st.checkbox("Bisoprolol", key="chk_hm_biso")
        if chk_hm_biso:
            c_d, c_s = st.columns([2, 1])
            hm_biso_dose = c_d.selectbox("Dose", ["2.5 mg OD", "1.25 mg OD", "3.75 mg OD", "5 mg OD", "7.5 mg OD", "10 mg OD"], key="sel_hm_biso_dose")
            hm_biso_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_biso_stat")
            hm_biso_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_biso_reason", placeholder="e.g. Reason for change / withholding")
            med_name = f"Bisoprolol {hm_biso_dose}"
            entry_str = f"• {med_name} — [{hm_biso_stat}]" + (f" (Reason: {hm_biso_reason})" if hm_biso_reason else "")
            home_meds_list.append(entry_str)
            if hm_biso_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((med_name, hm_biso_stat, hm_biso_reason))
            else:
                withheld_home_meds.append((med_name, hm_biso_stat, hm_biso_reason))

    # 16. Custom Home Meds
    chk_hm_custom = st.checkbox("Other Pre-Admission Home Medications", key="chk_hm_custom")
    if chk_hm_custom:
        c_d, c_s = st.columns([2, 1])
        hm_custom_name = c_d.text_input("Medication & Dose Details", value="", key="txt_hm_custom_name", placeholder="e.g. Symbicort Turbuhaler 160/4.5 2 puffs BD")
        hm_custom_stat = c_s.selectbox("Action / Status", hm_statuses, key="sel_hm_custom_stat")
        hm_custom_reason = st.text_input("Reason for Status Change / Notes", value="", key="txt_hm_custom_reason")
        if hm_custom_name:
            entry_str = f"• {hm_custom_name} — [{hm_custom_stat}]" + (f" (Reason: {hm_custom_reason})" if hm_custom_reason else "")
            home_meds_list.append(entry_str)
            if hm_custom_stat in ["Continue in ward and discharge", "Withheld and restart on discharge", "Reduce", "Increase"]:
                continued_home_meds.append((hm_custom_name, hm_custom_stat, hm_custom_reason))
            else:
                withheld_home_meds.append((hm_custom_name, hm_custom_stat, hm_custom_reason))

    # Live Preview Box
    if home_meds_list:
        with st.expander("📋 Live Pre-Admission Medications Reconciliation Preview", expanded=True):
            st.markdown("**Master Reconciliation List:**")
            for hline in home_meds_list:
                st.markdown(hline)
            st.markdown("---\n**Group A: Active / Continued / Restarted Home Meds:**")
            if continued_home_meds:
                for name, stat, reason in continued_home_meds:
                    r_str = f" *(Reason: {reason})*" if reason else ""
                    st.markdown(f"• {name} — **[{stat}]**{r_str}")
            else:
                st.markdown("• *Nil home medications continued/restarted.*")
            st.markdown("**Pre-Admission Meds Withheld / Discontinued / Off:**")
            if withheld_home_meds:
                for name, stat, reason in withheld_home_meds:
                    r_str = f" *(Reason: {reason})*" if reason else ""
                    st.markdown(f"• {name} — **[{stat}]**{r_str}")
            else:
                st.markdown("• *Nil home medications withheld/discontinued.*")

    st.markdown("---")
    st.markdown("---")
    st.subheader("Select Prescribed Discharge Medications")
    st.caption("Check ONLY newly initiated or actively prescribed discharge medications below.")

    col_m1, col_m2 = st.columns(2)
    with col_m1:
        # 1. Pantoprazole
        m_panto = st.checkbox("Pantoprazole", value=True, key="chk_m_panto")
        val_panto = ""
        if m_panto:
            val_panto = "40mg OD (Fixed)"
                
        # 2. Calcium Carbonate (CaCO3)
        m_caco3 = st.checkbox("Calcium Carbonate (CaCO3)", value=False, key="chk_m_caco3")
        val_caco3 = ""
        if m_caco3:
            c1, c2 = st.columns(2)
            with c1:
                caco_dose = st.selectbox("Dose", ["500 mg", "1 g", "1.5 g", "2 g"], key="sel_caco_dose")
            with c2:
                caco_freq = st.selectbox("Freq", ["BD", "OD", "TDS", "PRN"], key="sel_caco_freq")
            val_caco3 = f"{caco_dose} {caco_freq}"
                
        # 3. Rocaltriol / Calcitriol
        m_rocal = st.checkbox("Rocaltriol / Calcitriol", value=False, key="chk_m_rocal")
        val_rocal = ""
        if m_rocal:
            c1, c2 = st.columns(2)
            with c1:
                rocal_dose = st.selectbox("Dose", ["0.25 mcg", "0.5 mcg", "0.75 mcg", "1 mcg"], key="sel_rocal_dose")
            with c2:
                rocal_freq = st.selectbox("Freq", ["OD", "BD", "PRN"], key="sel_rocal_freq")
            val_rocal = f"{rocal_dose} {rocal_freq}"
        
        # 4. SGLT2i
        m_sglt2 = st.checkbox("Dapagliflozin / Empagliflozin", value=True, key="chk_m_sglt2")
        val_sglt2 = ""
        if m_sglt2:
            sglt2_choice = st.selectbox("Regimen", ["Dapagliflozin 10mg OD (Fixed)", "Empagliflozin 10mg OD", "Empagliflozin 25mg OD"], key="sel_sglt2_choice")
            val_sglt2 = sglt2_choice

        # 5. Spironolactone
        m_spiro = st.checkbox("Spironolactone", value=False, key="chk_m_spiro")
        val_spiro = ""
        if m_spiro:
            c1, c2 = st.columns(2)
            with c1:
                spiro_dose = st.selectbox("Dose", ["25 mg", "12.5 mg", "37.5 mg", "50 mg"], key="sel_spiro_dose")
            with c2:
                spiro_freq = st.selectbox("Freq", ["OD", "BD", "PRN"], key="sel_spiro_freq")
            val_spiro = f"{spiro_dose} {spiro_freq}"

        # 6. Frusemide
        m_fruse = st.checkbox("Frusemide", value=True, key="chk_m_fruse")
        val_fruse = ""
        if m_fruse:
            c1, c2 = st.columns(2)
            with c1:
                fruse_dose = st.selectbox("Dose", ["40 mg", "20 mg", "60 mg", "80 mg"], key="sel_fruse_dose")
            with c2:
                fruse_freq = st.selectbox("Freq", ["OD", "BD", "TDS", "QID", "PRN"], key="sel_fruse_freq")
            val_fruse = f"{fruse_dose} {fruse_freq}"

        # 7. Amlodipine
        m_amlo = st.checkbox("Amlodipine", value=False, key="chk_m_amlo")
        val_amlo = ""
        if m_amlo:
            c1, c2 = st.columns(2)
            with c1:
                amlo_dose = st.selectbox("Dose", ["5 mg", "10 mg"], key="sel_amlo_dose")
            with c2:
                amlo_freq = st.selectbox("Freq", ["OD", "BD", "PRN"], key="sel_amlo_freq")
            val_amlo = f"{amlo_dose} {amlo_freq}"

        # 8. Aspirin / Glyprin
        m_glyprin = st.checkbox("Aspirin / Glyprin", value=True, key="chk_m_glyprin")
        val_glyprin = ""
        if m_glyprin:
            val_glyprin = "1 tablet (100mg) OD (Fixed)"

        # 9. Atorvastatin
        m_atorva = st.checkbox("Atorvastatin", value=True, key="chk_m_atorva")
        val_atorva = ""
        if m_atorva:
            c1, c2 = st.columns(2)
            with c1:
                atorva_dose = st.selectbox("Dose", ["40 mg", "80 mg"], key="sel_atorva_dose")
            with c2:
                atorva_freq = st.selectbox("Freq", ["ON (Night)", "OD", "PRN"], key="sel_atorva_freq")
            val_atorva = f"{atorva_dose} {atorva_freq}"
        
        # 10. Bisoprolol
        m_biso = st.checkbox("Bisoprolol", value=False, key="chk_m_biso")
        val_biso = ""
        if m_biso:
            c1, c2 = st.columns(2)
            with c1:
                biso_dose = st.selectbox("Dose", ["1.25 mg", "2.5 mg", "3.75 mg", "5 mg"], key="sel_biso_dose")
            with c2:
                biso_freq = st.selectbox("Freq", ["OD", "BD", "PRN"], key="sel_biso_freq")
            val_biso = f"{biso_dose} {biso_freq}"

    with col_m2:
        # 11. Perindopril
        m_perin = st.checkbox("Perindopril", value=False, key="chk_m_perin")
        val_perin = ""
        if m_perin:
            c1, c2 = st.columns(2)
            with c1:
                perin_dose = st.selectbox("Dose", ["2 mg", "4 mg", "6 mg", "8 mg"], key="sel_perin_dose")
            with c2:
                perin_freq = st.selectbox("Freq", ["OD", "BD", "PRN"], key="sel_perin_freq")
            val_perin = f"{perin_dose} {perin_freq}"

        # 12. ARNI (Sacubitril / Valsartan)
        m_arni = st.checkbox("Entresto (Sacubitril / Valsartan)", value=False, key="chk_m_arni")
        val_arni = ""
        if m_arni:
            c1, c2 = st.columns(2)
            with c1:
                arni_dose = st.selectbox("Dose", ["25 mg", "50 mg", "100 mg", "150 mg", "200 mg"], key="sel_arni_dose")
            with c2:
                arni_freq = st.selectbox("Freq", ["BD", "OD", "PRN"], key="sel_arni_freq")
            val_arni = f"{arni_dose} {arni_freq}"

        # 13. Metformin (IR & XR)
        m_metformin = st.checkbox("Metformin", value=False, key="chk_m_metformin")
        val_metformin = ""
        if m_metformin:
            c1, c2, c3 = st.columns([1.5, 1, 1])
            with c1:
                met_form = st.selectbox("Form", ["Metformin IR", "Metformin XR"], key="sel_met_form")
            with c2:
                met_dose = st.selectbox("Dose", ["500 mg", "1 g"], key="sel_met_dose")
            with c3:
                met_freq = st.selectbox("Freq", ["BD", "OD", "TDS", "PRN"], key="sel_met_freq")
            val_metformin = f"{met_form} {met_dose} {met_freq}"

        # 14. Gliclazide (Standard & MR)
        m_gliclazide = st.checkbox("Gliclazide", value=False, key="chk_m_gliclazide")
        val_gliclazide = ""
        if m_gliclazide:
            c1, c2, c3 = st.columns([1.5, 1, 1])
            with c1:
                glic_form = st.selectbox("Form", ["Gliclazide Standard", "Gliclazide MR"], key="sel_glic_form")
            with c2:
                if glic_form == "Gliclazide MR":
                    glic_dose = st.selectbox("Dose", ["30 mg", "60 mg", "90 mg", "120 mg"], key="sel_glic_dose_mr")
                else:
                    glic_dose = st.selectbox("Dose", ["40 mg", "80 mg", "120 mg", "160 mg"], key="sel_glic_dose_std")
            with c3:
                glic_freq = st.selectbox("Freq", ["OD", "BD", "PRN"], key="sel_glic_freq")
            val_gliclazide = f"{glic_form} {glic_dose} {glic_freq}"
                
        # 15. Subcutaneous Insulin Regimens
        m_insulin = st.checkbox("SC Insulin Regimens", value=False, key="chk_m_insulin")
        val_insulin = ""
        if m_insulin:
            st.caption("Configure Prescribed Discharge Subcutaneous Insulin (Supports Dual / Basal-Bolus combination):")
            ins_types_options = ["SC Actrapid", "SC NovoRapid", "SC Insulatard", "SC Mixtard", "SC Glargine / Lantus", "SC Humalog", "SC Levemir"]
            ins_freq_options = ["TDS", "BD", "ON", "OD", "QID"]
            
            c1, c2, c3 = st.columns([1.5, 1, 1])
            with c1:
                ins_t1 = st.selectbox("Insulin #1 Type", ins_types_options, index=0, key="sel_ins_t1")
            with c2:
                ins_d1 = st.text_input("Dose #1", value="8u", key="txt_ins_d1")
            with c3:
                ins_f1 = st.selectbox("Freq #1", ins_freq_options, index=0, key="sel_ins_f1")
                
            c4, c5, c6 = st.columns([1.5, 1, 1])
            with c4:
                ins_t2 = st.selectbox("Insulin #2 (Optional)", ["None"] + ins_types_options, index=3, key="sel_ins_t2")
            with c5:
                ins_d2 = st.text_input("Dose #2", value="10u" if ins_t2 != "None" else "", key="txt_ins_d2")
            with c6:
                ins_f2 = st.selectbox("Freq #2", ins_freq_options, index=2, key="sel_ins_f2")
                
            val_insulin = f"{ins_t1} {ins_d1} {ins_f1}"
            if ins_t2 and ins_t2 != "None" and ins_d2.strip():
                val_insulin += f" + {ins_t2} {ins_d2} {ins_f2}"

        # 16. Prazosin
        m_prazosin = st.checkbox("Prazosin", value=False, key="chk_m_prazosin")
        val_prazosin = ""
        if m_prazosin:
            c1, c2 = st.columns(2)
            with c1:
                prazo_dose = st.selectbox("Dose", ["0.5 mg", "1 mg", "1.5 mg", "2 mg"], key="sel_prazo_dose")
            with c2:
                prazo_freq = st.selectbox("Freq", ["TDS", "QID", "BD", "PRN"], key="sel_prazo_freq")
            val_prazosin = f"{prazo_dose} {prazo_freq}"

        # 17. Zincofer
        m_zincofer = st.checkbox("Zincofer", value=False, key="chk_m_zincofer")
        val_zincofer = ""
        if m_zincofer:
            c1, c2 = st.columns(2)
            with c1:
                zinc_dose = st.selectbox("Dose", ["1 tablet", "2 tablets"], key="sel_zinc_dose")
            with c2:
                zinc_freq = st.selectbox("Freq", ["OD", "BD", "PRN"], key="sel_zinc_freq")
            val_zincofer = f"{zinc_dose} {zinc_freq}"

        # 18. Vit B12 / Folate / Multivitamins
        m_vit = st.checkbox("Vit B12 / Folate / Multivitamins", value=False, key="chk_m_vit")
        val_vit = ""
        if m_vit:
            c1, c2 = st.columns(2)
            with c1:
                vit_dose = st.selectbox("Dose", ["1 tablet", "2 tablets"], key="sel_vit_dose")
            with c2:
                vit_freq = st.selectbox("Freq", ["OD", "BD", "PRN"], key="sel_vit_freq")
            val_vit = f"{vit_dose} {vit_freq}"

        # 19. Syp Morphine
        m_morphine = st.checkbox("Syp Morphine", value=False, key="chk_m_morphine")
        val_morphine = ""
        if m_morphine:
            c1, c2 = st.columns(2)
            with c1:
                morph_dose = st.text_input("Dosage (e.g. 5mg / 2.5ml)", value="5mg", key="txt_morph_dose")
            with c2:
                morph_freq = st.selectbox("Freq", ["4-hourly", "PRN", "OD", "BD", "TDS", "QID"], key="sel_morph_freq")
            val_morphine = f"{morph_dose} {morph_freq}"

        # 20. Paracetamol (PCM)
        m_pcm = st.checkbox("Paracetamol (PCM)", value=False, key="chk_m_pcm")
        val_pcm = ""
        if m_pcm:
            c1, c2 = st.columns(2)
            with c1:
                pcm_dose = st.selectbox("Dose", ["1 g (2 tablets)", "500 mg (1 tablet)"], key="sel_pcm_dose")
            with c2:
                pcm_freq = st.selectbox("Freq", ["QID PRN", "TDS PRN", "QID", "TDS", "PRN"], key="sel_pcm_freq")
            val_pcm = f"{pcm_dose} {pcm_freq}"

    med_custom = st.text_area("Additional Discharge Medications", value="", key="txt_med_custom")

    # Oral Steroid Regimen Section
    st.subheader("Oral Prednisolone & Dexamethasone Regimen")
    
    # Prednisolone
    chk_p_reg = st.checkbox("Prescribe Oral Prednisolone Regimen", key="chk_p_reg")
    pred_steps_list = []
    pred_regimen_summary = ""
    if chk_p_reg:
        p_ind = st.text_input("Indication", value="COPD / Asthma / ILD Flare", key="txt_p_ind")
        st.markdown("**Configure Step-by-Step Tapering Steps:**")
        
        c_s1, c_s2, c_s3 = st.columns(3)
        with c_s1:
            p_d1 = st.selectbox("Step 1 Dose", ["30 mg", "40 mg", "50 mg", "60 mg", "20 mg", "15 mg", "10 mg", "5 mg"], key="sel_p_d1")
            p_f1 = st.selectbox("Step 1 Freq", ["OD", "BD", "OFF"], key="sel_p_f1")
            p_dur1 = st.selectbox("Step 1 Duration", ["5 days", "3 days", "7 days", "10 days", "14 days"], key="sel_p_dur1")
            if p_f1 != "OFF":
                pred_steps_list.append(f"  - Step 1: Prednisolone {p_d1} {p_f1} for {p_dur1}")

        with c_s2:
            p_d2 = st.selectbox("Step 2 Dose", ["20 mg", "30 mg", "15 mg", "10 mg", "5 mg"], key="sel_p_d2")
            p_f2 = st.selectbox("Step 2 Freq", ["OD", "BD", "OFF"], key="sel_p_f2")
            p_dur2 = st.selectbox("Step 2 Duration", ["5 days", "3 days", "7 days", "10 days"], key="sel_p_dur2")
            if p_f2 != "OFF":
                pred_steps_list.append(f"  - Step 2: Then {p_d2} {p_f2} for {p_dur2}")

        with c_s3:
            p_d3 = st.selectbox("Step 3 Dose", ["10 mg", "15 mg", "5 mg"], key="sel_p_d3")
            p_f3 = st.selectbox("Step 3 Freq", ["OD", "BD", "OFF"], key="sel_p_f3")
            p_dur3 = st.selectbox("Step 3 Duration", ["5 days", "3 days", "7 days"], key="sel_p_dur3")
            if p_f3 != "OFF":
                pred_steps_list.append(f"  - Step 3: Then {p_d3} {p_f3} for {p_dur3}")

        c_s4, c_s5 = st.columns(2)
        with c_s4:
            p_d4 = st.selectbox("Step 4 Dose", ["5 mg", "10 mg"], key="sel_p_d4")
            p_f4 = st.selectbox("Step 4 Freq", ["OFF", "OD"], key="sel_p_f4")
            p_dur4 = st.selectbox("Step 4 Duration", ["5 days", "3 days", "Then OFF"], key="sel_p_dur4")
            if p_f4 != "OFF":
                pred_steps_list.append(f"  - Step 4: Then {p_d4} {p_f4} for {p_dur4}")

        pred_regimen_summary = f"Oral Prednisolone Regimen (Indication: {p_ind}):\n" + "\n".join(pred_steps_list)
        st.text_area("Oral Prednisolone Regimen Summary Box", value=pred_regimen_summary, height=130)

    # Dexamethasone
    chk_d_reg = st.checkbox("Prescribe Oral Dexamethasone Regimen", key="chk_d_reg")
    dexa_steps_list = []
    dexa_regimen_summary = ""
    if chk_d_reg:
        d_ind = st.text_input("Indication (Dexa)", value="Brain Edema / Flare", key="txt_d_ind")
        st.markdown("**Configure Step-by-Step Steps:**")
        
        cd_1, cd_2 = st.columns(2)
        with cd_1:
            d_d1 = st.selectbox("Step 1 Dose (Dexa)", ["6 mg", "8 mg", "4 mg", "2 mg"], key="sel_d_d1")
            d_f1 = st.selectbox("Step 1 Freq (Dexa)", ["OD", "BD", "OFF"], key="sel_d_f1")
            d_dur1 = st.selectbox("Step 1 Duration (Dexa)", ["5 days", "3 days", "7 days", "10 days"], key="sel_d_dur1")
            if d_f1 != "OFF":
                dexa_steps_list.append(f"  - Step 1: Dexamethasone {d_d1} {d_f1} for {d_dur1}")

        with cd_2:
            d_d2 = st.selectbox("Step 2 Dose (Dexa)", ["4 mg", "2 mg", "1 mg"], key="sel_d_d2")
            d_f2 = st.selectbox("Step 2 Freq (Dexa)", ["OD", "OFF"], key="sel_d_f2")
            d_dur2 = st.selectbox("Step 2 Duration (Dexa)", ["5 days", "3 days", "Then OFF"], key="sel_d_dur2")
            if d_f2 != "OFF":
                dexa_steps_list.append(f"  - Step 2: Then {d_d2} {d_f2} for {d_dur2}")

        dexa_regimen_summary = f"Oral Dexamethasone Regimen (Indication: {d_ind}):\n" + "\n".join(dexa_steps_list)
        st.text_area("Oral Dexamethasone Regimen Summary Box", value=dexa_regimen_summary, height=110)

    # Other Steroid Regimen
    chk_ste_custom = st.checkbox("Prescribe Other Steroid Regimen", key="chk_ste_custom")
    ste_custom = ""
    ste_custome = ""
    ste_custom_summary = ""
    if chk_ste_custom:
        ste_custom = st.text_area("Other Steroid Regimen Details", value="", key="txt_ste_custom", placeholder="e.g. Oral Methylprednisolone 16mg OD tapering over 10 days")
        ste_custome = ste_custom
        if ste_custom.strip():
            ste_custom_summary = f"Other Steroid Regime: {ste_custom.strip()}"
            st.text_area("Other Steroid Regimen Summary Box", value=ste_custom_summary, height=90)






    # Live Medication Reconciliation Preview Box
    st.markdown("---")
    st.subheader("📋 Live Medication Reconciliation Preview")
    st.caption("⚡ Live preview of how your home medications & discharge prescriptions will appear in your Discharge Summary & Referral Letter:")
    
    rec_data = _get_reconciled_meds_data(st.session_state)
    live_home_meds_list = rec_data['home_meds_list']
    live_continued_home_meds = rec_data['continued_home_meds']
    live_withheld_home_meds = rec_data['withheld_home_meds']
    live_pred_regimen_summary = rec_data['pred_regimen_summary']
    live_dexa_regimen_summary = rec_data['dexa_regimen_summary']
    live_ste_custom_summary = rec_data.get('ste_custom_summary', '')

    live_med_preview = "1. Master Pre-Admission / Home Medication Reconciliation List:\n"
    if live_home_meds_list:
        for hline in live_home_meds_list:
            live_med_preview += f"{hline}\n"
    else:
        live_med_preview += "• Nil pre-admission home medications recorded.\n"

    live_med_preview += "\n2. Group A: Active / Continued / Restarted Pre-Admission (Home) Medications:\n"
    if live_continued_home_meds:
        for name, stat, reason in live_continued_home_meds:
            r_str = f" (Reason: {reason})" if reason else ""
            live_med_preview += f"• {name} — [{stat}]{r_str}\n"
    else:
        live_med_preview += "• Nil pre-admission home medications continued or restarted.\n"

    live_med_preview += "\n3. Group B: Newly Initiated Discharge Medications:\n"
    med_idx_live = 1
    if m_panto: live_med_preview += f"{med_idx_live}. Pantoprazole: {val_panto}\n"; med_idx_live += 1
    if m_caco3: live_med_preview += f"{med_idx_live}. Calcium Carbonate: {val_caco3}\n"; med_idx_live += 1
    if m_rocal: live_med_preview += f"{med_idx_live}. Rocaltrol: {val_rocal}\n"; med_idx_live += 1
    if m_sglt2: live_med_preview += f"{med_idx_live}. SGLT2i: {val_sglt2}\n"; med_idx_live += 1
    if m_spiro: live_med_preview += f"{med_idx_live}. Spironolactone: {val_spiro}\n"; med_idx_live += 1
    if m_fruse: live_med_preview += f"{med_idx_live}. Frusemide: {val_fruse}\n"; med_idx_live += 1
    if m_amlo: live_med_preview += f"{med_idx_live}. Amlodipine: {val_amlo}\n"; med_idx_live += 1
    if m_glyprin: live_med_preview += f"{med_idx_live}. Glyprin / Aspirin: {val_glyprin}\n"; med_idx_live += 1
    if m_atorva: live_med_preview += f"{med_idx_live}. Atorvastatin: {val_atorva}\n"; med_idx_live += 1
    if m_biso: live_med_preview += f"{med_idx_live}. Bisoprolol: {val_biso}\n"; med_idx_live += 1
    if m_perin: live_med_preview += f"{med_idx_live}. Perindopril: {val_perin}\n"; med_idx_live += 1
    if m_arni: live_med_preview += f"{med_idx_live}. ARNI: {val_arni}\n"; med_idx_live += 1
    if m_metformin: live_med_preview += f"{med_idx_live}. Metformin: {val_metformin}\n"; med_idx_live += 1
    if m_gliclazide: live_med_preview += f"{med_idx_live}. Gliclazide: {val_gliclazide}\n"; med_idx_live += 1
    if m_insulin: live_med_preview += f"{med_idx_live}. Insulin: {val_insulin}\n"; med_idx_live += 1
    if m_prazosin: live_med_preview += f"{med_idx_live}. Prazosin: {val_prazosin}\n"; med_idx_live += 1
    if m_zincofer: live_med_preview += f"{med_idx_live}. Zincofer: {val_zincofer}\n"; med_idx_live += 1
    if m_vit: live_med_preview += f"{med_idx_live}. Vitamins: {val_vit}\n"; med_idx_live += 1
    if m_morphine: live_med_preview += f"{med_idx_live}. Syp Morphine: {val_morphine}\n"; med_idx_live += 1
    if m_pcm: live_med_preview += f"{med_idx_live}. Paracetamol: {val_pcm}\n"; med_idx_live += 1
    if med_custom: live_med_preview += f"• Additional Discharge Meds: {med_custom}\n"
    if med_idx_live == 1 and not med_custom:
        live_med_preview += "• Nil newly initiated discharge medications.\n"

    if live_pred_regimen_summary:
        live_med_preview += f"\n4. Oral Steroid Tapering Regimen:\n{live_pred_regimen_summary}\n"
    if live_dexa_regimen_summary:
        live_med_preview += f"\n4. Oral Steroid Tapering Regimen:\n{live_dexa_regimen_summary}\n"
    if live_ste_custom_summary:
        live_med_preview += f"\n4. Oral Steroid Tapering Regimen:\n{live_ste_custom_summary}\n"

    live_med_preview += "\n5. Pre-Admission Medications Withheld / Discontinued:\n"
    if live_withheld_home_meds:
        for name, stat, reason in live_withheld_home_meds:
            r_str = f" (Reason: {reason})" if reason else ""
            live_med_preview += f"• {name} — [{stat}]{r_str}\n"
    else:
        live_med_preview += "• Nil pre-admission home medications withheld or discontinued.\n"

    st.session_state["txt_live_med_preview"] = live_med_preview
    st.text_area("📋 Live Medication Reconciliation Summary Box (Copyable Preview)", value=live_med_preview, height=260, key="txt_live_med_preview")

with tab7:
    st.header("6. Final Review & Export Options")
    st.subheader("AIM Rapid Review Clinic & Follow-Up Plan")
    aim_clinic_plan = st.text_area("AIM Clinic Appointment & Issues to Review/Plan", value="Review symptoms, fluid balance, repeat renal profile & electrolyte monitoring.", key="txt_aim_clinic_plan")
    other_clinic_plan = st.text_area("Other Subspecialty Clinic Follow-Ups (Nephro/Cardio/Resp)", value="", key="txt_other_clinic_plan")
    red_flags = st.text_area("Refer Back / Emergency Return Criteria Provided to Patient", value="Severe dyspnea at rest, acute chest pain, high fever (>38°C), marked reduction in urine output (<500ml/day), acute giddiness/syncope, or sudden pedal swelling.", key="txt_red_flags")
    mo_name1 = st.text_input("Medical Officer Name (Preparing Summary)", value="", key="txt_mo1_name")
    vmo_name = st.text_input("Visiting Medical Officer (VMO) / Attending Specialist", value=st.session_state.get('txt_vmo_name', ''), key="txt_vmo_name_tab7", placeholder="e.g. Dr Carmen Koay Gaik Bee")
    mo_name2 = st.text_input("Medical Officer Incharged / Specialist", value="", key="txt_mo2_name")

    # Row Data for Demographics Tables in DOCX
    row_data = [
        (f"Patient Name: {patient_name}", f"RN / MRN: {rn_mrn}"),
        (f"IC / Passport: {ic_passport}", f"Age / Sex: {age_sex}"),
        (f"Admission Date: {adm_date}", f"Discharge Date: {dis_date}"),
        (f"Referral Source: {referral_place} {f'({referral_other})' if referral_other else ''}", f"Ward / Bed: {ward_bed}"),
        (f"Attending Doctor: {attending_dr} {f'(VMO: {vmo_name})' if vmo_name else ''}", f"Subspecialty Team: {subspec_team}")
    ]

    # Inotropes string helper
    inotropes_str = ", ".join(inotropes_ward) if inotropes_ward else "Nil in ward"
    if inotropes_remarks:
        inotropes_str += f" ({inotropes_remarks})"

    # Format Standard Ward Care Summary
    so_summary_items = []
    if txt_so_fluid_balance_aim: so_summary_items.append(f"• Fluid Balance Aim: {txt_so_fluid_balance_aim}")
    if chk_so_salt: so_summary_items.append("• Diet: Low Salt / Cardiac Diet Protocol")
    if chk_so_dm_diet: so_summary_items.append("• Diet: Diabetic (DM) Diet Protocol")
    if chk_so_cbg: so_summary_items.append(f"• DXT / Reflo Monitoring Target: {txt_so_dxt_target}")
    if chk_so_vte: so_summary_items.append(f"• DVT Prophylaxis: {so_vte_detail}")
    if chk_so_cardiac_mon: so_summary_items.append("• Monitoring: Continuous Cardiac Telemetry")
    if chk_so_io: so_summary_items.append("• Nursing: Strict Input / Output (I/O) Charting")
    if chk_so_weight: so_summary_items.append("• Nursing: Daily Weight Monitoring")
    if chk_so_fluid_res: so_summary_items.append(f"• Fluid Restriction: {so_fluid_res_amount}")
    if so_notes: so_summary_items.append(f"• Additional Orders/Remarks: {so_notes}")
    
    standing_orders_summary = "Standard Ward Care Orders (Individualised):\n" + "\n".join(so_summary_items) if so_summary_items else ""

    # Inpatient Antibiotics/Medication text
    inpatient_regimen_text = "\n".join(inmed_list) if inmed_list else "Nil specific IV antibiotics selected."
    if inmed_custom:
        inpatient_regimen_text += f"\n• Other Inpatient Meds/Infusions: {inmed_custom}"

    # Shared helpers
    dial_info = f"Acute Dialysis: {dialysis_needed} " + (f"(Mode: {dialysis_mode}" + (f", Date: {dialysis_date}" if dialysis_date else "") + (f", Recovery: {renal_recovery}" if renal_recovery else "") + ")" if dialysis_needed == "Yes" else "") + "\n"

    active_labs = []
    for p_name, (p_n, p_u, v1, v2, v3, v4, v5) in lab_inputs.items():
        if v1 or v2 or v3 or v4 or v5:
            active_labs.append((p_n, p_u, v1, v2, v3, v4, v5))
    num_rows = len(active_labs) + 1
    headers = ["Parameter", date_adm_str, date_mid1_str, date_mid2_str, date_mid3_str, date_dis_str]

    # Build Dynamic Plain Text Summary
    summary_text = (
        "================================================================================\n"
        " ACUTE INTERNAL MEDICINE — RAPID REVIEW CLINIC DISCHARGE SUMMARY\n"
        "================================================================================\n\n"
        "[ 1. PATIENT DEMOGRAPHICS & METADATA ]\n"
        f"Patient Name: {patient_name}    RN/MRN: {rn_mrn}\n"
        f"IC/Passport: {ic_passport}    Age/Sex: {age_sex}\n"
        f"Admission Date: {adm_date}    Discharge Date: {dis_date}\n"
        f"Referral Source: {referral_place} {f'({referral_other})' if referral_other else ''}\n"
        f"Ward/Bed: {ward_bed}    Attending Team: {attending_dr}\n"
        f"Subspecialty Team: {subspec_team}\n"
        f"Contact No: {contact_num}    Caretaker: {caretaker}\n"
        f"Address: {address}\n\n"
        "[ 2. PROBLEM LIST & DIAGNOSES ]\nPrimary Diagnoses:\n"
    )
    
    has_primary = False
    if p_ccf: summary_text += "• Decompensated Heart Failure\n"; has_primary = True
    if p_apo: summary_text += "• Acute Pulmonary Edema\n"; has_primary = True
    if p_copd: summary_text += "• Acute Exacerbation of COPD / Asthma\n"; has_primary = True
    if p_bronch: summary_text += f"• Bronchiectasis ({bronch_type}): {bronch_detail}\n"; has_primary = True
    if p_ild: summary_text += f"• Interstitial Lung Disease ({ild_type}): {ild_detail}\n"; has_primary = True
    if p_sepsis: summary_text += f"• Severe Sepsis secondary to: {sepsis_source}\n"; has_primary = True
    if p_poisoning: summary_text += f"• Poisoning: {poisoning_detail}\n"; has_primary = True
    if p_pneu: summary_text += f"• Severe Pneumonia ({pneu_type}): {pneu_detail}\n"; has_primary = True
    if p_snake: summary_text += f"• Snake Bite with Envenomation: {snake_detail}\n"; has_primary = True
    if p_acs: summary_text += f"• Acute Coronary Syndrome ({acs_type}) - TIMI: {acs_timi}\n"; has_primary = True
    if s_acs: summary_text += "• Secondary Acute Coronary Syndrome\n"; has_primary = True
    if p_pe: summary_text += f"• Pulmonary Embolism ({pe_category}){f' [Resp Mod: {pe_resp_mod}]' if pe_resp_mod != 'None / Not Applicable' else ''}\n"; has_primary = True
    if p_stroke_pri:
        summary_text += f"• Acute Stroke ({stroke_type}): {stroke_subtype}\n"
        if nihss_score: summary_text += f"  - NIHSS Score: {nihss_score}\n"
        has_primary = True
    if p_withdrawal: summary_text += f"• Drug Withdrawal ({withdrawal_type})\n"; has_primary = True
    if p_seizure: summary_text += f"• Seizures ({seizure_type}){f': {seizure_detail}' if seizure_detail else ''}\n"; has_primary = True
    if other_primary: summary_text += f"• Others: {other_primary}\n"; has_primary = True
    if not has_primary: summary_text += "• Nil acute primary diagnoses selected.\n"

    summary_text += "\nSecondary Problems:\n"
    has_sec = False
    if s_aki: summary_text += f"• AKI due to: {aki_cause if aki_cause else 'Diagnosed'}\n"; has_sec = True
    if s_ards: summary_text += f"• ARDS ({ards_severity if ards_severity else 'Diagnosed'})\n"; has_sec = True
    if s_rv_dys: summary_text += "• Right Ventricular Dysfunction / Failure\n"; has_sec = True
    if s_arrhythmia: summary_text += f"• Cardiac Arrhythmia: {arrhythmia_detail if arrhythmia_detail else 'Diagnosed'}\n"; has_sec = True
    if s_stroke: summary_text += f"• Stroke (Secondary){f': {s_stroke_detail}' if s_stroke_detail else ''}\n"; has_sec = True
    if s_pe_sec: summary_text += f"• Pulmonary Embolism (Secondary){f': {s_pe_detail}' if s_pe_detail else ''}\n"; has_sec = True
    if other_secondary: summary_text += f"• Others: {other_secondary}\n"; has_sec = True
    if not has_sec: summary_text += "• Nil acute secondary problems.\n"

    summary_text += "\nComorbidities:\n"
    if c_hf:
        hf_str = f"• Heart Failure: {hf_stage}"
        if hf_subtype: hf_str += f" [{hf_subtype}]"
        if hf_detail: hf_str += f": {hf_detail}"
        summary_text += f"{hf_str}\n"
    if c_ckd_early: summary_text += f"• CKD: {ckd_stage_sel}{f' ({ckd_baseline})' if ckd_baseline else ''}\n"
    if c_esrf: summary_text += f"• Advanced CKD / ESRF: {esrf_cat}{f' ({esrf_detail})' if esrf_detail else ''}\n"
    if c_cad: summary_text += f"• CAD / ASCVD: {cad_detail if cad_detail else 'Diagnosed'}\n"
    if c_dm: summary_text += f"• Diabetes Mellitus: {dm_detail if dm_detail else 'Diagnosed'}\n"
    if c_htn: summary_text += "• Hypertension\n"
    if other_comorb: summary_text += f"• Other Comorbidities: {other_comorb}\n"

    if frailty_selected or nyha_mets != "Not Specified" or func_notes:
        summary_text += "\nFunctional Status & Capacity:\n"
        if frailty_selected: summary_text += f"• Mobility / Frailty: {', '.join(frailty_selected)}\n"
        if nyha_mets != "Not Specified": summary_text += f"• NYHA / METS Capacity: {nyha_mets}\n"
        if func_notes: summary_text += f"• Functional Notes: {func_notes}\n"

    dp_lines = []
    txt_first = st.session_state.get('txt_wr_first', '').strip()
    dt_first = st.session_state.get('dt_wr_first')
    str_first = dt_first.strftime("%d/%m/%Y") if dt_first else ""
    if txt_first: dp_lines.append(f"  - Ward First Review (Admission Round){f' [{str_first}]' if str_first else ''}: {txt_first}")
    
    txt_predis = st.session_state.get('txt_wr_predis', '').strip()
    dt_predis = st.session_state.get('dt_wr_predis')
    str_predis = dt_predis.strftime("%d/%m/%Y") if dt_predis else ""
    if txt_predis: dp_lines.append(f"  - Predischarge Day Review (Discharge Round){f' [{str_predis}]' if str_predis else ''}: {txt_predis}")
    
    txt_overall = st.session_state.get('txt_wr_overall', '').strip()
    if txt_overall: dp_lines.append(f"  - Overall Management Summary & Active Plan: {txt_overall}")
    daily_plan_str = "• Daily Ward Round Progression & Plan:\n" + "\n".join(dp_lines) if dp_lines else "• Daily Ward Round Plan: Standard care completed"

    summary_text += (
        "\n[ 3. CLINICAL PROGRESS, POCUS & CEILING OF CARE ]\n"
        f"Main Presentation: {presentation}\n"
        f"Initial Acute Interventions:\n"
        f"• Oxygen: {int_o2} {f'({int_o2_remarks})' if int_o2_remarks else ''}\n"
        f"• Fluid Bolus: {int_fluid} {f'({int_fluid_remarks})' if int_fluid_remarks else ''}\n"
        f"• Inotropes: {int_inotropes} {f'({int_inotropes_acute_remarks})' if int_inotropes_acute_remarks else ''}\n"
        f"• Initial POCUS (By {ed_pocus_performer}): {ed_scan_findings if ed_scan_findings else 'N/A'}\n\n"
        "Bedside Critical Care & Haemodynamic Parameters (By " + str(st.session_state.get('txt_rev_physician', 'Dr Carmen Koay Gaik Bee')) + "):\n"
        f"• Vitals: HR {st.session_state.get('num_hr_bpm', 90)} bpm | BP {st.session_state.get('num_sbp_mmHg', 120)}/{st.session_state.get('num_dbp_mmHg', 80)} mmHg | MAP: {calc_map} mmHg | Shock Index: {calc_shock_index}\n"
        f"• Respiratory & Gas Exchange: RR {st.session_state.get('num_rr_min', 18)}/min | SpO2 {st.session_state.get('num_spo2_pct', 98)}% on FiO2 {st.session_state.get('num_fio2_pct', 21)}% | S/F Ratio: {calc_sf_ratio} | ROX Index: {calc_rox_index}\n"
        f"• Perfusion & Neuro: CRT {st.session_state.get('num_crt_sec', 2.0)}s | Periphery: {st.session_state.get('sel_periphery_status', 'Warm')} | Mental Status: {st.session_state.get('txt_mental_status', 'Alert')} | Lactate: {st.session_state.get('num_serum_lactate', 1.2)} mmol/L\n"
        f"• Renal Function: Cockcroft-Gault CrCl: {calc_crcl} mL/min (Weight: {st.session_state.get('num_pt_weight_kg', 60.0)} kg)\n\n"
        "Ward Clinical Progress:\n"
        f"• Highest Oxygen Modality in Ward: {max_o2_modality} (FiO2: {max_fio2}, Duration: {o2_duration})\n"
        f"• Oxygen Concentrator Needed at Discharge: {o2_conc_dis} {f'(Duration: {o2_conc_duration})' if o2_conc_duration else ''}\n"
        f"• Ward Inotropic Support Required: {inotropes_str}\n\n"
        f"{daily_plan_str}\n\n"
        "Inpatient Medications & Treatment Regimen:\n"
        f"{inpatient_regimen_text}\n\n"
        "Ward POCUS & Diagnostics:\n"
        f"• Cardiac: {pocus_heart} | Lung: {pocus_lung}\n"
        f"• PLR: {pocus_plr} | Vessels: {pocus_vessels} | Others: {pocus_others}\n"
        f"• Clinical Interpretation: {pocus_interp}\n"
        f"• ECG: {ecg_findings} | CXR: {cxr_findings} | Other Imagings: {other_ix}\n\n"
    )

    proc_summary_lines = []
    if proc_pleural:
        dt_str = f" [{proc_pleural_date}]" if proc_pleural_date else ""
        det_str = f": {proc_pleural_detail}" if proc_pleural_detail else ""
        proc_summary_lines.append(f"  - Pleural Aspiration / Drainage{dt_str}{det_str}")
    if proc_ascitic:
        dt_str = f" [{proc_ascitic_date}]" if proc_ascitic_date else ""
        det_str = f": {proc_ascitic_detail}" if proc_ascitic_detail else ""
        proc_summary_lines.append(f"  - Paracentesis{dt_str}{det_str}")
    if proc_lp:
        dt_str = f" [{proc_lp_date}]" if proc_lp_date else ""
        det_str = f": {proc_lp_detail}" if proc_lp_detail else ""
        proc_summary_lines.append(f"  - Lumbar Puncture{dt_str}{det_str}")
    if proc_cvl:
        det_str = f": {proc_cvl_detail}" if proc_cvl_detail else ""
        proc_summary_lines.append(f"  - Central Venous Line (CVL){det_str}")
    if proc_hd_cath:
        det_str = f": {proc_hd_detail}" if proc_hd_detail else ""
        proc_summary_lines.append(f"  - Acute Dialysis Catheter{det_str}")
    if proc_others_chk:
        det_str = f": {proc_others_detail}" if proc_others_detail else ""
        proc_summary_lines.append(f"  - Other Procedure{det_str}")

    if proc_summary_lines:
        summary_text += "• Procedures Performed:\n" + "\n".join(proc_summary_lines) + "\n"
    else:
        summary_text += "• Procedures Performed: None\n"

    if dialysis_needed == "Yes":
        dial_details = f"Mode: {dialysis_mode}"
        if dialysis_date: dial_details += f", Date: {dialysis_date}"
        if renal_recovery: dial_details += f", Recovery: {renal_recovery}"
        summary_text += f"• Acute Dialysis: Yes ({dial_details})\n"
    else:
        summary_text += "• Acute Dialysis: No\n"

    summary_text += (
        "\nResuscitation Code & Ceiling of Care:\n"
        f"• Advanced Directive: {Advance_directive}\n"
        f"• Resuscitation Status: {', '.join(resus_code_selected) if resus_code_selected else 'Full Code'}\n"
        f"• Ceiling Interventions: {ceiling_str}\n"
        f"• Directives / Notes: {resus_notes if resus_notes else 'NIL'}\n\n"
    )

    if standing_orders_summary:
        summary_text += f"{standing_orders_summary}\n\n"

    # Section 4: ABG + Labs
    summary_text += "[ 4. LABORATORY & DIAGNOSTIC TRENDS ]\n"
    
    # Check if ABG has data & calculate active indices
    abg_times = [
        st.session_state.get("txt_abg_time_1", "ABG #1") or "ABG #1",
        st.session_state.get("txt_abg_time_2", "ABG #2") or "ABG #2",
        st.session_state.get("txt_abg_time_3", "ABG #3") or "ABG #3",
        st.session_state.get("txt_abg_time_4", "ABG #4") or "ABG #4",
        st.session_state.get("txt_abg_time_5", "ABG #5") or "ABG #5",
        st.session_state.get("txt_abg_time_6", "ABG #6") or "ABG #6",
        st.session_state.get("txt_abg_time_7", "ABG #7") or "ABG #7",
        st.session_state.get("txt_abg_time_8", "ABG #8") or "ABG #8",
        st.session_state.get("txt_abg_time_9", "ABG #9") or "ABG #9",
        st.session_state.get("txt_abg_time_10", "ABG #10") or "ABG #10",
    ]
    has_abg = any(v for vals in abg_inputs.values() for v in vals)
    active_abg_indices = [i for i in range(10) if any(len(abg_inputs[lbl]) > i and abg_inputs[lbl][i] for lbl in abg_inputs)]
    if not active_abg_indices and has_abg:
        active_abg_indices = list(range(10))

    if has_abg:
        summary_text += f"Serial Arterial Blood Gas (ABG) Flowsheet:\n"
        hdr_str = f"{'Parameter':<18} | " + " | ".join(f"{str(abg_times[i]):<10}" for i in active_abg_indices) + "\n"
        summary_text += hdr_str
        summary_text += "-"*len(hdr_str) + "\n"
        for label, vals in abg_inputs.items():
            row_vals = [vals[i] if i < len(vals) else "" for i in active_abg_indices]
            if any(row_vals):
                summary_text += f"{label:<18} | " + " | ".join(f"{str(v):<10}" for v in row_vals) + "\n"
        summary_text += "\n"

    summary_text += f"Main Laboratory Flowsheet:\n"
    summary_text += f"{'Parameter':<18} | {str(date_adm_str):<12} | {str(date_mid1_str):<12} | {str(date_mid2_str):<12} | {str(date_mid3_str):<12} | {str(date_dis_str):<12}\n"
    summary_text += "-"*80 + "\n"
    for p_name, (p_n, p_u, v1, v2, v3, v4, v5) in lab_inputs.items():
        if v1 or v2 or v3 or v4 or v5:
            lbl = f"{p_n} ({p_u})" if p_u != "Custom" else p_n
            summary_text += f"{str(lbl):<18} | {str(v1):<12} | {str(v2):<12} | {str(v3):<12} | {str(v4):<12} | {str(v5):<12}\n"

    summary_text += "\n[ 5. DISCHARGE MEDICATIONS & MEDICATION RECONCILIATION ]\n"
    
    # Master Reconciliation List
    summary_text += "Complete Pre-Admission / Home Medication Reconciliation List:\n"
    if home_meds_list:
        for hline in home_meds_list:
            summary_text += f"{hline}\n"
    else:
        summary_text += "• Nil pre-admission home medications recorded.\n"

    # Group A: Continued / Adjusted Home Meds
    summary_text += "\nGroup A: Active / Continued / Restarted Pre-Admission (Home) Medications:\n"
    if continued_home_meds:
        for name, stat, reason in continued_home_meds:
            r_str = f" (Reason/Notes: {reason})" if reason else ""
            summary_text += f"• {name} — [{stat}]{r_str}\n"
    else:
        summary_text += "• Nil pre-admission home medications continued or restarted.\n"

    # Group B: Newly Initiated Discharge Meds
    summary_text += "\nGroup B: Newly Initiated Discharge Medications:\n"
    med_idx = 1
    if m_panto: summary_text += f"{med_idx}. Pantoprazole: {val_panto}\n"; med_idx += 1
    if m_caco3: summary_text += f"{med_idx}. Calcium Carbonate: {val_caco3}\n"; med_idx += 1
    if m_rocal: summary_text += f"{med_idx}. Rocaltrol: {val_rocal}\n"; med_idx += 1
    if m_sglt2: summary_text += f"{med_idx}. SGLT2i: {val_sglt2}\n"; med_idx += 1
    if m_spiro: summary_text += f"{med_idx}. Spironolactone: {val_spiro}\n"; med_idx += 1
    if m_fruse: summary_text += f"{med_idx}. Frusemide: {val_fruse}\n"; med_idx += 1
    if m_amlo: summary_text += f"{med_idx}. Amlodipine: {val_amlo}\n"; med_idx += 1
    if m_glyprin: summary_text += f"{med_idx}. Glyprin / Aspirin: {val_glyprin}\n"; med_idx += 1
    if m_atorva: summary_text += f"{med_idx}. Atorvastatin: {val_atorva}\n"; med_idx += 1
    if m_biso: summary_text += f"{med_idx}. Bisoprolol: {val_biso}\n"; med_idx += 1
    if m_perin: summary_text += f"{med_idx}. Perindopril: {val_perin}\n"; med_idx += 1
    if m_arni: summary_text += f"{med_idx}. ARNI: {val_arni}\n"; med_idx += 1
    if m_metformin: summary_text += f"{med_idx}. Metformin: {val_metformin}\n"; med_idx += 1
    if m_gliclazide: summary_text += f"{med_idx}. Gliclazide: {val_gliclazide}\n"; med_idx += 1
    if m_insulin: summary_text += f"{med_idx}. Insulin: {val_insulin}\n"; med_idx += 1
    if m_prazosin: summary_text += f"{med_idx}. Prazosin: {val_prazosin}\n"; med_idx += 1
    if m_zincofer: summary_text += f"{med_idx}. Zincofer: {val_zincofer}\n"; med_idx += 1
    if m_vit: summary_text += f"{med_idx}. Vitamins: {val_vit}\n"; med_idx += 1
    if m_morphine: summary_text += f"{med_idx}. Syp Morphine: {val_morphine}\n"; med_idx += 1
    if m_pcm: summary_text += f"{med_idx}. Paracetamol: {val_pcm}\n"; med_idx += 1
    if med_custom: summary_text += f"• Additional Discharge Meds: {med_custom}\n"

    if chk_p_reg and pred_regimen_summary:
        summary_text += f"\n{pred_regimen_summary}\n"
    chk_ste_custom = st.session_state.get('chk_ste_custom', False)
    ste_custom = st.session_state.get('txt_ste_custom', '').strip()
    ste_custome = ste_custom

    if chk_d_reg and dexa_regimen_summary:
        summary_text += f"\n{dexa_regimen_summary}\n"
    if chk_ste_custom and ste_custom:
        summary_text += f"• Other Steroid Regime: {ste_custom}\n"

    # Withheld / Stopped Pre-admission Meds
    summary_text += "\nPre-Admission Medications Withheld / Discontinued:\n"
    if withheld_home_meds:
        for name, stat, reason in withheld_home_meds:
            r_str = f" (Reason: {reason})" if reason else ""
            summary_text += f"• {name} — [{stat}]{r_str}\n"
    else:
        summary_text += "• Nil pre-admission home medications withheld or discontinued.\n"

    summary_text += (
        "\n[ 6. TO COME AGAIN (TCA) / FOLLOW-UP PLAN & REFER BACK CRITERIA ]\n"
        f"• TCA AIM Rapid Review Clinic Plan: {aim_clinic_plan}\n"
        f"• TCA Other Specialist Clinic Appointments: {other_clinic_plan}\n"
        f"• Refer Back / Emergency Return Criteria: {red_flags}\n\n"
        f"Medical Officer: {mo_name1} {f'(VMO: {vmo_name})' if vmo_name else ''} {f'(Incharge: {mo_name2})' if mo_name2 else ''}    Signature: _______________    Date: ________"
    )

    # UI Section for Plain Text Box
    st.subheader("Generated Summary Preview")
    st.session_state["txt_summary_preview"] = summary_text
    st.text_area("Plain Text Summary (Copyable for Electronic Health Record / HIS)", value=summary_text, height=350, key="txt_summary_preview")

    # Define DOCX & PDF generators for Discharge Summary
    def generate_docx():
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
        run_t = p_title.add_run("ACUTE INTERNAL MEDICINE — RAPID REVIEW CLINIC DISCHARGE SUMMARY")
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
        p_prog.add_run(f"• Highest Oxygen Modality: {max_o2_modality} (FiO2: {max_fio2}, Duration: {o2_duration})\n")
        p_prog.add_run(f"• Oxygen Concentrator Needed: {o2_conc_dis} ({o2_conc_duration})\n")
        p_prog.add_run(f"• Ward Inotropes: {inotropes_str}\n\n")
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

        if standing_orders_summary:
            p_prog.add_run(f"\n\n{standing_orders_summary}")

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

        # Section 5: Meds
        add_sec_heading("[ 5. DISCHARGE MEDICATIONS & MEDICATION RECONCILIATION ]")
        p_meds = doc.add_paragraph()
        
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

        # Section 6
        add_sec_heading("[ 6. TO COME AGAIN (TCA) / FOLLOW-UP PLAN & REFER BACK CRITERIA ]")
        p_plan = doc.add_paragraph()
        p_plan.add_run(f"• TCA AIM Rapid Review Clinic Plan: {aim_clinic_plan}\n")
        p_plan.add_run(f"• TCA Other Specialist Clinic Appointments: {other_clinic_plan}\n")
        p_plan.add_run(f"• Refer Back / Emergency Return Criteria: {red_flags}\n\n")
        p_plan.add_run(f"Medical Officer: {mo_name1} {f'(VMO: {vmo_name})' if vmo_name else ''} {f'(Incharge: {mo_name2})' if mo_name2 else ''}    Signature: _______________ Date: ________")

        target = io.BytesIO()
        doc.save(target)
        return target.getvalue()

    def generate_pdf():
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
        story.append(Paragraph("ACUTE INTERNAL MEDICINE — RAPID REVIEW CLINIC DISCHARGE SUMMARY", title_style))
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

        if standing_orders_summary:
            story.append(Paragraph(f"<b>{standing_orders_summary.replace(chr(10), '<br/>')}</b>", body_style))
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

        # Section 5
        story.append(Paragraph("[ 5. DISCHARGE MEDICATIONS & MEDICATION RECONCILIATION ]", h_style))
        
        m_pdf_text = "<b>Master Pre-Admission / Home Medication Reconciliation List:</b><br/>"
        if home_meds_list:
            for hline in home_meds_list:
                m_pdf_text += f"{hline}<br/>"
        else:
            m_pdf_text += "• Nil pre-admission home medications recorded.<br/>"

        m_pdf_text += "<br/><b>Group A: Active / Continued / Restarted Pre-Admission (Home) Medications:</b><br/>"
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
            f"• <b>TCA AIM Rapid Review Clinic Plan:</b> {aim_clinic_plan}<br/>"
            f"• <b>TCA Other Specialist Clinic Appointments:</b> {other_clinic_plan}<br/>"
            f"• <b>Refer Back / Emergency Return Criteria:</b> {red_flags}<br/><br/>"
            f"<b>Medical Officer:</b> {mo_name1} {f'(VMO: {vmo_name})' if vmo_name else ''} {f'(Incharge: {mo_name2})' if mo_name2 else ''}&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<b>Signature:</b> _______________&nbsp;&nbsp;&nbsp;&nbsp;<b>Date:</b> ________"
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
            use_container_width=True
        )
        st.caption("📱 **Mobile Tip**: **Press & Hold (Long Press)** and choose **'Download Linked File'** to keep the app screen open.")

    with col_down2:
        if globals().get("HAS_REPORTLAB", False) and pdf_bytes:
            st.download_button(
                label="📑 Download Formatted PDF Document (.pdf)",
                data=pdf_bytes,
                file_name=f"AIM_Discharge_{rn_mrn if rn_mrn else 'Draft'}.pdf",
                mime="application/pdf",
                use_container_width=True
            )
        else:
            st.info("💡 **PDF Export Note**: Word (.docx) export is ready! To enable PDF downloads, add `reportlab` to your `requirements.txt` file in GitHub.")

    # SECTION B: CLINICAL REFERRAL LETTER EXPORTER
    st.markdown("---")
    st.subheader("✉️ Section B: Clinical Referral Letter Exporter")
    st.caption("⚡ Generate a formal consultation/referral letter formatted identically to the full discharge summary for outpatient clinics, KKs, or inter-hospital transfers.")

    col_ref1, col_ref2 = st.columns(2)
    with col_ref1:
        ref_target_facility = st.text_input("Target Referral Facility / Clinic", value="Klinik Kesihatan / Hospital Cluster", key="txt_ref_facility")
        ref_target_dept = st.text_input("Receiving Department / Specialist", value="Cardiology / Nephrology / General Medicine", key="txt_ref_dept")
    with col_ref2:
        ref_urgency = st.selectbox("Urgency Level", ["Routine (Within 2–4 weeks)", "Semi-Urgent (Within 1 week)", "Urgent / Immediate Transfer"], key="sel_ref_urgency")
        ref_reason = st.text_area("Primary Reason for Referral & Clinical Question", value="For continuation of clinical care, optimization of guideline-directed medical therapy, and monitoring of renal function.", key="txt_ref_reason")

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
        p_prog.add_run(f"• Highest Oxygen Modality: {max_o2_modality} (FiO2: {max_fio2}, Duration: {o2_duration})\n")
        p_prog.add_run(f"• Oxygen Concentrator Needed: {o2_conc_dis} ({o2_conc_duration})\n")
        p_prog.add_run(f"• Ward Inotropes: {inotropes_str}\n\n")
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

        if standing_orders_summary:
            p_prog.add_run(f"\n\n{standing_orders_summary}")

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

        if standing_orders_summary:
            rstory.append(Paragraph(f"<b>{standing_orders_summary.replace(chr(10), '<br/>')}</b>", body_style))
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
            use_container_width=True
        )
        st.caption("📱 **Mobile Tip**: **Press & Hold (Long Press)** and choose **'Download Linked File'** to keep the app screen open.")

    with col_ref_d2:
        if globals().get("HAS_REPORTLAB", False) and ref_pdf_bytes:
            st.download_button(
                label="✉️ Download Formatted Referral Letter (.pdf)",
                data=ref_pdf_bytes,
                file_name=f"Referral_Letter_{rn_mrn if rn_mrn else 'Draft'}.pdf",
                mime="application/pdf",
                use_container_width=True
            )
        else:
            st.info("💡 **PDF Export Note**: Word (.docx) export is ready! To enable PDF downloads, add `reportlab` to your `requirements.txt` file in GitHub.")
