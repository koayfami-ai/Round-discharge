home/adminuser/venv/lib/python3.14/site-packages/streamlit/runtime/scriptru  
  nner/exec_code.py:136 in exec_func_with_error_handling                        
                                                                                
  /home/adminuser/venv/lib/python3.14/site-packages/streamlit/runtime/scriptru  
  nner/script_runner.py:953 in code_to_exec                                     
                                                                                
  /mount/src/round-discharge/app.py:3761 in <module>                            
                                                                                
    3758 │                                                                      
    3759 │   proc_summary_lines = []                                            
    3760 │   if proc_pleural:                                                   
  ❱ 3761 │   │   dt_str = f" [{proc_pleural_date}]" if proc_pleural_date else   
    3762 │   │   det_str = f": {proc_pleural_detail}" if proc_pleural_detail e  
    3763 │   │   proc_summary_lines.append(f"  - Pleural Aspiration / Drainage  
    3764 │   if proc_ascitic:                                                   
────────────────────────────────────────────────────────────────────────────────
NameError: name 'proc_pleural_date' is not defined
