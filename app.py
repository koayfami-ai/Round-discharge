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
    page_title="AIM Rapid Review Clinic Discharge & Referral Portal v48",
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
tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
    "1. Demographics",
    "2. Problem List & Comorbidities",
    "3. Progress, POCUS & Resuscitation",
    "4. Lab & Imaging Trends",
    "5. Medications",
    "6. Review & Export"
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
    st.header("3. Ward Clinical Progress, POCUS & Resuscitation Directives")
    
    st.subheader("🏥 Bedside Critical Care & Haemodynamic Calculators")
    st.caption("⚡ Auto-calculates MAP, Shock Index, S/F Ratio, ROX Index, and Cockcroft-Gault CrCl in real-time!")

    c_cc1, c_cc2, c_cc3 = st.columns(3)
    with c_cc1:
        rev_physician = st.text_input("Reviewing Physician", value="Dr Carmen Koay Gaik Bee", key="txt_rev_physician")
        pt_weight_kg = st.number_input("Patient Weight (kg)", min_value=10.0, max_value=250.0, value=60.0, step=0.5, key="num_pt_weight_kg")
        crt_sec = st.number_input("Capillary Refill Time (CRT sec)", min_value=0.0, max_value=20.0, value=2.0, step=0.1, key="num_crt_sec")
        periphery_status = st.selectbox("Periphery", ["Warm", "Cold", "Mottled"], key="sel_periphery_status")

    with c_cc2:
        hr_bpm = st.number_input("Heart Rate (bpm)", min_value=0, max_value=300, value=90, key="num_hr_bpm")
        rr_min = st.number_input("Respiratory Rate (/min)", min_value=0, max_value=80, value=18, key="num_rr_min")
        sbp_mmHg = st.number_input("Systolic BP (mmHg)", min_value=0, max_value=300, value=120, key="num_sbp_mmHg")
        dbp_mmHg = st.number_input("Diastolic BP (mmHg)", min_value=0, max_value=200, value=80, key="num_dbp_mmHg")

    with c_cc3:
        spo2_pct = st.number_input("SpO2 (%)", min_value=0, max_value=100, value=98, key="num_spo2_pct")
        fio2_pct = st.number_input("FiO2 (%)", min_value=21, max_value=100, value=21, key="num_fio2_pct")
        mental_status = st.text_input("Mental Status / GCS", value="Alert, GCS 15/15", key="txt_mental_status")
        serum_lactate = st.number_input("Serum Lactate (mmol/L)", min_value=0.0, max_value=30.0, value=1.2, step=0.1, key="num_serum_lactate")

    # Auto-Calculated Outputs Display
    calc_map = round(dbp_mmHg + (sbp_mmHg - dbp_mmHg) / 3.0, 1) if sbp_mmHg > 0 else 0.0
    calc_shock_index = round(hr_bpm / sbp_mmHg, 2) if sbp_mmHg > 0 else 0.0
    calc_sf_ratio = round((spo2_pct / fio2_pct) * 100.0, 1) if fio2_pct > 0 else 0.0
    calc_rox_index = round((spo2_pct / fio2_pct) / (rr_min if rr_min > 0 else 1.0), 2) if fio2_pct > 0 else 0.0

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
    calc_crcl = round(((140 - pt_age_val) * pt_weight_kg) / (0.814 * scr_val_umol) * (0.85 if is_female else 1.0), 1) if scr_val_umol > 0 else 0.0

    st.markdown("##### 📊 Live Auto-Calculated Haemodynamic & Respiratory Parameters")
    m_col1, m_col2, m_col3, m_col4, m_col5 = st.columns(5)
    with m_col1:
        st.metric("Calculated MAP", f"{calc_map} mmHg", delta="≥ 65 mmHg Target" if calc_map >= 65 else "Hypotension Alert!", delta_color="normal" if calc_map >= 65 else "inverse")
    with m_col2:
        st.metric("Shock Index", f"{calc_shock_index}", delta="Normal (<0.7)" if calc_shock_index < 0.7 else "Elevated (Shock Risk)", delta_color="normal" if calc_shock_index < 0.7 else "inverse")
    with m_col3:
        st.metric("S/F Ratio", f"{calc_sf_ratio}", delta="≥ 315 Normal" if calc_sf_ratio >= 315 else "< 315 Hypoxemia", delta_color="normal" if calc_sf_ratio >= 315 else "inverse")
    with m_col4:
        st.metric("ROX Index", f"{calc_rox_index}", delta="≥ 4.88 Safe" if calc_rox_index >= 4.88 else "< 4.88 High Intubation Risk", delta_color="normal" if calc_rox_index >= 4.88 else "inverse")
    with m_col5:
        st.metric("Cockcroft CrCl", f"{calc_crcl} mL/min", delta="Normal / Mild" if calc_crcl >= 60 else "Renal Impairment", delta_color="normal" if calc_crcl >= 60 else "inverse")

    st.markdown("---")
    st.subheader("Main Presentation & Acute Interventions")
    presentation = st.text_area("Main Presentation & Associated Symptoms/Signs", value="", key="txt_presentation")
        
    st.markdown("#### 🚑 Initial Acute Interventions")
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

    st.subheader("Ward Clinical Progress & Hemodynamic Monitoring")
    col_prog1, col_prog2 = st.columns(2)
    with col_prog1:
        max_o2_modality = st.selectbox("Highest Oxygenation in Ward", ["Room Air", "Nasal Cannula", "High Flow Mask (HFM)", "HFNC", "CPAP / BiPAP", "Invasive Mechanical Ventilation"], key="sel_max_o2")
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

    st.subheader("📅 Daily Ward Round Progression & Management Plan")
    st.caption("⚡ Record daily ward round notes with dates. Use the interactive **9-Point Note Builder** (VS, Pt Gen, POCUS, Inotropes, Oxygen, IV/Oral Meds, Ix Reviewed, Family Discussion, Plan) OR type directly into the text boxes!")

    def _render_day_block(day_label, date_key, text_key, prefix_key):
        dt_val = st.date_input(f"{day_label} Date", value=None, format="DD/MM/YYYY", key=date_key)
        date_str = dt_val.strftime("%d/%m/%Y") if dt_val else ""
        
        col_b1, col_b2 = st.columns([1.5, 1])
        with col_b1:
            if st.button(f"⚡ Copy Live Problem List, Vitals & Meds", key=f"btn_copy_live_{prefix_key}", use_container_width=True):
                active_prob_str = _get_active_problem_list_summary(st.session_state)
                # Live calculated values
                live_hr = st.session_state.get('num_hr_bpm', 90)
                live_sbp = st.session_state.get('num_sbp_mmHg', 120)
                live_dbp = st.session_state.get('num_dbp_mmHg', 80)
                live_rr = st.session_state.get('num_rr_min', 18)
                live_spo2 = st.session_state.get('num_spo2_pct', 98)
                live_fio2 = st.session_state.get('num_fio2_pct', 21)
                
                # Live POCUS & Diagnostics
                live_pocus_h = st.session_state.get('txt_pocus_heart', '')
                live_pocus_l = st.session_state.get('txt_pocus_lung', '')
                live_pocus_v = st.session_state.get('txt_pocus_vessels', '')
                live_pocus_plr = st.session_state.get('txt_pocus_plr', '')
                pocus_summary_str = f"Cardiac: {live_pocus_h or 'EF normal'} | Lung: {live_pocus_l or 'A-lines'} | Vessels: {live_pocus_v or 'IVC collapsible'}"
                
                # Live Inotropes
                live_ino_list = st.session_state.get('mult_inotropes_ward', [])
                live_ino_rem = st.session_state.get('txt_inotropes_remarks', '')
                ino_summary_str = ", ".join(live_ino_list) if live_ino_list else "Nil"
                if live_ino_rem: ino_summary_str += f" ({live_ino_rem})"
                
                # Live O2
                live_o2_mod = st.session_state.get('sel_max_o2', 'Room Air')
                live_o2_fio2 = st.session_state.get('txt_max_fio2', '21')
                o2_summary_str = f"{live_o2_mod} (FiO2 {live_o2_fio2}%)"
                
                # Live Meds
                live_meds_custom = st.session_state.get('txt_inmed_custom', '')
                meds_summary_str = live_meds_custom if live_meds_custom else "As prescribed on chart"
                
                # Live Ix
                live_ecg = st.session_state.get('txt_ecg', '')
                live_cxr = st.session_state.get('txt_cxr', '')
                ix_summary_str = f"ECG: {live_ecg or 'Normal'} | CXR: {live_cxr or 'Clear'}"
                
                # Resus status
                live_resus = st.session_state.get('sel_resus_status', 'Full Code')
                
                st.session_state[text_key] = (
                    f"• 1. Problem List: {active_prob_str}\n"
                    f"• 2. VS: HR {live_hr} bpm, BP {live_sbp}/{live_dbp} mmHg, RR {live_rr}/min, SpO2 {live_spo2}% (FiO2 {live_fio2}%)\n"
                    f"• 3. Pt Gen & Perfusion: Alert, comfortable, CRT <2s, lactate normal\n"
                    f"• 4. POCUS: {pocus_summary_str}\n"
                    f"• 5. Inotropes: {ino_summary_str}\n"
                    f"• 6. Oxygen Therapy: {o2_summary_str}\n"
                    f"• 7. IV & Oral Meds: {meds_summary_str}\n"
                    f"• 8. Ix Reviewed: {ix_summary_str}\n"
                    f"• 9. Family & Plan: Code: {live_resus} | Plan: Continue current care"
                )
                st.rerun()

        with col_b2:
            if st.button(f"📋 Blank 9-Point Template", key=f"btn_tpl_{prefix_key}", use_container_width=True):
                active_prob_str = _get_active_problem_list_summary(st.session_state)
                st.session_state[text_key] = (
                    f"• 1. Problem List: {active_prob_str}\n"
                    "• 2. VS: HR __ bpm, BP __/__ mmHg, RR __/min, SpO2 __% (FiO2 __%)\n"
                    "• 3. Pt Gen & Perfusion: Alert, comfortable, no acute distress\n"
                    "• 4. POCUS: Cardiac: __ | Lung: __ | IVC: __ | PLR: __\n"
                    "• 5. Inotropes: Nil / __\n"
                    "• 6. Oxygen Therapy: Room Air / __\n"
                    "• 7. IV & Oral Meds: __\n"
                    "• 8. Ix Reviewed: Labs: __ | ABG: __ | Imaging: __\n"
                    "• 9. Family & Plan: 1. __ 2. __"
                )
                st.rerun()

        txt_val = st.text_area(f"{day_label} Plan / Progress Notes", value=st.session_state.get(text_key, ""), key=text_key, height=150, placeholder="e.g. 1. Problem List, 2. VS, 3. Pt Gen, 4. POCUS, 5. Inotropes, 6. O2, 7. Meds, 8. Ix, 9. Family & Plan")
        
        with st.expander(f"🛠️ Interactive 9-Point Note Builder ({day_label})", expanded=False):
            st.caption(f"Fill any of the 9 structured fields below and click 'Compile Note' to populate {day_label}:")
            active_prob_str = _get_active_problem_list_summary(st.session_state)
            
            c1, c2 = st.columns(2)
            with c1:
                v_prob = st.text_input("1. Problem List / Diagnoses", value=active_prob_str, key=f"txt_{prefix_key}_prob")
                v_vs = st.text_input("2. VS (Vital Signs)", key=f"txt_{prefix_key}_vs", placeholder="e.g. HR 88, BP 120/80, MAP 93, SpO2 98%")
                v_gen = st.text_input("3. Pt Gen (General Condition)", key=f"txt_{prefix_key}_gen", placeholder="e.g. Alert, comfortable, CRT <2s")
                v_pocus = st.text_input("4. POCUS Findings", key=f"txt_{prefix_key}_pocus", placeholder="e.g. Cardiac EF ~55%, Lung Bilateral A-lines")
                v_ino = st.text_input("5. Inotropes / Vasopressors", key=f"txt_{prefix_key}_ino", placeholder="e.g. Nil / Noradrenaline 0.05 mcg/kg/min")
            with c2:
                v_o2 = st.text_input("6. Oxygen Therapy", key=f"txt_{prefix_key}_o2", placeholder="e.g. Room Air / HFNC 40L 0.4")
                v_meds = st.text_input("7. IV & Oral Meds", key=f"txt_{prefix_key}_meds", placeholder="e.g. IV Tazosin Day 3, T. Augmentin 625mg TDS")
                v_ix = st.text_input("8. Ix Reviewed (Labs, ABG, CXR)", key=f"txt_{prefix_key}_ix", placeholder="e.g. RP: Cr 110 (improving), CXR clearing")
                v_fam = st.text_area("9. Family & Plan", key=f"txt_{prefix_key}_plan", height=68, placeholder="e.g. Updated family. 1. Complete IV Tazosin 2. Repeat RP")
            
            if st.button(f"⚡ Compile 9-Point Note into {day_label}", key=f"btn_apply_{prefix_key}", use_container_width=True):
                compiled_parts = []
                if v_prob.strip(): compiled_parts.append(f"• 1. Problem List: {v_prob.strip()}")
                if v_vs.strip(): compiled_parts.append(f"• 2. VS: {v_vs.strip()}")
                if v_gen.strip(): compiled_parts.append(f"• 3. Pt Gen & Perfusion: {v_gen.strip()}")
                if v_pocus.strip(): compiled_parts.append(f"• 4. POCUS: {v_pocus.strip()}")
                if v_ino.strip(): compiled_parts.append(f"• 5. Inotropes: {v_ino.strip()}")
                if v_o2.strip(): compiled_parts.append(f"• 6. Oxygen Therapy: {v_o2.strip()}")
                if v_meds.strip(): compiled_parts.append(f"• 7. IV & Oral Meds: {v_meds.strip()}")
                if v_ix.strip(): compiled_parts.append(f"• 8. Ix Reviewed: {v_ix.strip()}")
                if v_fam.strip(): compiled_parts.append(f"• 9. Family & Plan: {v_fam.strip()}")
                
                st.session_state[text_key] = "\n".join(compiled_parts)
                st.success(f"✅ Populated {day_label} text area!")
                st.rerun()

    
