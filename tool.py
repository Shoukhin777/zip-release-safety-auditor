# Created and owned by Shoukhin.
"""Inspect ZIP member metadata without extracting any files."""
import argparse
import json
import re
import stat
import sys
import unicodedata
import zipfile

RESERVED={"CON","PRN","AUX","NUL",*(f"COM{x}" for x in "123456789¹²³"),*(f"LPT{x}" for x in "123456789¹²³")}

def positive(v):
    if type(v) is not int or v<=0:
        raise ValueError("limits must be positive integers")
    return v

def audit(archive,max_members=10000,max_total_bytes=2**30,max_member_bytes=2**28,max_ratio=200,max_diagnostics=100):
    for v in (max_members,max_total_bytes,max_member_bytes,max_ratio,max_diagnostics):
        positive(v)
    counts={}
    diagnostics=[]
    def report(index,code):
        counts[code]=counts.get(code,0)+1
        if len(diagnostics)<max_diagnostics:
            diagnostics.append({"member_index":index,"code":code})
    infos=archive.infolist()
    if len(infos)>max_members:
        report(None,"member_count_limit")
        return {"clean":False,"members":len(infos),"scanned":0,"declared_total_bytes":None,"finding_counts":counts,"diagnostics":diagnostics}
    seen={}
    ancestors=set()
    total=0
    for i,z in enumerate(infos,1):
        raw=z.orig_filename
        isdir=z.is_dir()
        total+=z.file_size
        if z.file_size>max_member_bytes: report(i,"member_size_limit")
        if z.file_size>max_ratio*max(1,z.compress_size): report(i,"compression_ratio_limit")
        if z.flag_bits&1: report(i,"encrypted")
        mode=(z.external_attr>>16)&0xffff
        kind=stat.S_IFMT(mode)
        if z.create_system==3 and kind not in (0,stat.S_IFREG,stat.S_IFDIR):
            report(i,"special_file")
        if z.create_system==3 and kind in (stat.S_IFREG,stat.S_IFDIR) and ((kind==stat.S_IFDIR)!=isdir):
            report(i,"type_mismatch")
        invalid=False
        if raw.startswith(("/","\\")) or re.match(r"^[A-Za-z]:",raw):
            report(i,"absolute_path");invalid=True
        if "\\" in raw:
            report(i,"backslash");invalid=True
        if any(ord(c)<32 or ord(c)==127 for c in raw):
            report(i,"control_character");invalid=True
        parts=(raw[:-1] if raw.endswith("/") else raw).split("/")
        if any(p in ("",".","..") for p in parts):
            report(i,"unsafe_component");invalid=True
        if any(p.rstrip(" .").split(".")[0].upper() in RESERVED or p.endswith((" ",".")) or any(c in '<>:"|?*' for c in p) for p in parts):
            report(i,"windows_path_hazard");invalid=True
        if invalid:
            continue
        key=tuple(unicodedata.normalize("NFC",p).casefold() for p in parts)
        if key in seen:
            report(i,"path_collision")
            if seen[key]!=isdir: report(i,"file_directory_conflict")
        if (not isdir and key in ancestors) or any(prefix in seen and not seen[prefix] for prefix in (key[:j] for j in range(1,len(key)))):
            report(i,"file_directory_conflict")
        ancestors.update(key[:j] for j in range(1,len(key)))
        # Preserve evidence of a file if a later directory collides with it.
        seen[key]=seen.get(key,True) and isdir
    if total>max_total_bytes: report(None,"total_size_limit")
    return {"clean":not counts,"members":len(infos),"scanned":len(infos),"declared_total_bytes":total,
            "finding_counts":dict(sorted(counts.items())),"diagnostics":diagnostics,
            "diagnostics_omitted":sum(counts.values())-len(diagnostics)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive")
    p.add_argument("--max-members",type=int,default=10000)
    p.add_argument("--max-total-bytes",type=int,default=2**30)
    p.add_argument("--max-member-bytes",type=int,default=2**28)
    p.add_argument("--max-ratio",type=int,default=200)
    a=p.parse_args()
    try:
        with zipfile.ZipFile(a.archive) as z:
            r=audit(z,a.max_members,a.max_total_bytes,a.max_member_bytes,a.max_ratio)
        print(json.dumps(r,indent=2))
    except (OSError,ValueError,zipfile.BadZipFile,NotImplementedError,RuntimeError):
        p.error("invalid ZIP archive or limits")
    return 0 if r["clean"] else 1
if __name__=="__main__": sys.exit(main())
