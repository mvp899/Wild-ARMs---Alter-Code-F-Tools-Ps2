#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Wild Arms Alter Code: F - Text Extractor / Recompiler
Target: SLUS_209.37 (PS2, ELF32/MIPS)

This tool is intentionally conservative:
- extracts text-like byte strings with their exact file offset and byte length;
- supports ASCII, Shift-JIS and UTF-16LE candidates;
- exports TXT and TSV projects;
- allows translation/editing in the TSV;
- recompiles by replacing bytes IN PLACE and padding the original field.
  This keeps all executable offsets unchanged.

Why not automatically move longer strings?
The supplied SLUS contains game-specific packed/encoded data. Moving strings
without knowing its pointer/index tables can corrupt the executable. Therefore
the safe mode refuses translations larger than the original field.

For a true unrestricted Portuguese patch, the next step is to identify the
game's dialogue table/encoding and then add a pointer-aware relocator.
"""

import os, re, csv, json, struct, hashlib, shutil, math
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

MAGIC = b"\x7fELF"

# Characters frequently present in Western/localized game text.
ASCII_ALLOWED = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}

def sha256(b):
    return hashlib.sha256(b).hexdigest()

def read_elf32(data):
    if len(data) < 52 or data[:4] != MAGIC:
        return None
    ident = data[:16]
    if ident[4] != 1 or ident[5] != 1:
        return None
    vals = struct.unpack_from("<16sHHIIIIIHHHHHH", data, 0)
    _, typ, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = vals
    return dict(type=typ, machine=machine, entry=entry, phoff=phoff, phnum=phnum,
                shoff=shoff, shnum=shnum, shstrndx=shstrndx)

def is_good_ascii(s):
    if len(s) < 5:
        return False
    # Avoid MIPS/code-looking runs.
    letters = sum(c.isalpha() for c in s)
    spaces = s.count(" ")
    punct = sum(c in ".,!?;:'\"-()[]/%&+" for c in s)
    weird = sum(ord(c) < 32 for c in s)
    if weird:
        return False
    return letters >= 2 and (letters + spaces + punct) / max(1, len(s)) >= 0.72

def scan_ascii(data, min_len=5):
    results = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        raw = m.group()
        try:
            text = raw.decode("ascii")
        except Exception:
            continue
        if is_good_ascii(text):
            results.append({
                "offset": m.start(), "length": len(raw), "encoding": "ascii",
                "text": text
            })
    return results

def valid_sjis_char(data, i):
    b = data[i]
    if 0x20 <= b <= 0x7E:
        return 1
    if b in (0x09, 0x0A, 0x0D):
        return 1
    if 0xA1 <= b <= 0xDF:
        return 1
    if (0x81 <= b <= 0x9F or 0xE0 <= b <= 0xFC) and i + 1 < len(data):
        c = data[i+1]
        if (0x40 <= c <= 0x7E) or (0x80 <= c <= 0xFC):
            return 2
    return 0

def scan_sjis(data, min_chars=6):
    """
    Conservative Shift-JIS scan. English ASCII is also valid SJIS, so
    ASCII-only runs are left to scan_ascii; this scanner mainly finds
    Japanese/multibyte or mixed runs.
    """
    out = []
    i = 0
    n = len(data)
    while i < n:
        start = i
        chars = 0
        multibyte = 0
        while i < n:
            step = valid_sjis_char(data, i)
            if not step:
                break
            if step == 2:
                multibyte += 1
            chars += 1
            i += step
            if i-start > 4096:
                break
        if chars >= min_chars and multibyte >= 2:
            raw = data[start:i]
            try:
                txt = raw.decode("shift_jis")
            except Exception:
                i = max(i, start+1)
                continue
            # Must contain meaningful printable characters.
            if sum(ch.isprintable() for ch in txt) / max(1,len(txt)) > .80:
                out.append({"offset": start, "length": len(raw), "encoding": "shift_jis",
                            "text": txt})
        i = max(i, start+1)
    return out

def scan_utf16(data, min_chars=5):
    out=[]
    i=0
    while i+2 <= len(data):
        start=i
        count=0
        while i+1 < len(data):
            c=data[i] | (data[i+1]<<8)
            if c==0:
                break
            if not (0x20 <= c <= 0x7E):
                break
            count += 1
            i += 2
        if count >= min_chars and i+1 < len(data) and data[i:i+2]==b"\0\0":
            raw=data[start:i]
            try: txt=raw.decode("utf-16le")
            except: txt=""
            if txt:
                out.append({"offset":start,"length":len(raw),"encoding":"utf-16le","text":txt})
            i += 2
        else:
            i = max(i, start+1)
    return out

def dedupe(items):
    seen=set()
    out=[]
    for x in sorted(items, key=lambda a:(a["offset"], -a["length"])):
        key=(x["offset"],x["length"])
        if key not in seen:
            seen.add(key); out.append(x)
    return out

def extract_project(path, outdir):
    path=Path(path)
    data=path.read_bytes()
    outdir=Path(outdir)
    outdir.mkdir(parents=True,exist_ok=True)

    elf=read_elf32(data)
    items=dedupe(scan_ascii(data)+scan_sjis(data)+scan_utf16(data))

    # Remove candidates inside another candidate at same offset.
    clean=[]
    occupied=[]
    for x in items:
        # Keep long, meaningful candidate when it completely contains a shorter one.
        contained=False
        for y in clean[-8:]:
            if y["offset"] <= x["offset"] < y["offset"]+y["length"] and x["length"] <= y["length"]:
                contained=True; break
        if not contained:
            clean.append(x)
    items=clean

    # Save original.
    shutil.copy2(path, outdir/"original.bin")

    project = {
        "tool": "WildArms_ACF_TextTool",
        "version": 1,
        "source_name": path.name,
        "source_size": len(data),
        "source_sha256": sha256(data),
        "elf": elf,
        "safe_recompile": "in_place_only",
        "items": items
    }
    (outdir/"project.json").write_text(json.dumps(project,ensure_ascii=False,indent=2),encoding="utf-8")

    with (outdir/"texts.tsv").open("w",encoding="utf-8",newline="") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n")
        w.writerow(["ID","OFFSET_HEX","OFFSET","LENGTH","ENCODING","ORIGINAL","TRANSLATION"])
        for idx,x in enumerate(items):
            w.writerow([idx,f"0x{x['offset']:08X}",x["offset"],x["length"],x["encoding"],x["text"],x["text"]])

    # Human-readable text list.
    lines=[]
    for idx,x in enumerate(items):
        lines.append(f"[{idx:05d}] 0x{x['offset']:08X}  {x['encoding']}  {x['length']} bytes")
        lines.append(x["text"].replace("\n","\\n"))
        lines.append("")
    (outdir/"texts.txt").write_text("\n".join(lines),encoding="utf-8")

    report = [
        "Wild Arms Alter Code: F - Text Extractor",
        "==========================================",
        f"Arquivo: {path.name}",
        f"Tamanho: {len(data):,} bytes",
        f"SHA-256: {sha256(data)}",
        f"ELF: {'sim' if elf else 'não'}",
        f"Arquivos candidatos: {len(items)}",
        "",
        "OBSERVAÇÃO:",
        "O executável contém muitos dados proprietários/estruturas binárias.",
        "As entradas acima são somente sequências que o programa consegue",
        "identificar com segurança como texto. O diálogo principal pode estar",
        "codificado/compactado em formato próprio do jogo.",
        "",
        "RECOMPILAÇÃO SEGURA:",
        "A tradução deve caber no mesmo número de bytes da entrada original.",
        "Isso preserva os offsets e evita quebrar ponteiros do executável.",
    ]
    (outdir/"report.txt").write_text("\n".join(report),encoding="utf-8")
    return len(items), report

def encode_text(text, enc):
    if enc=="ascii":
        return text.encode("ascii")
    if enc=="shift_jis":
        return text.encode("shift_jis")
    if enc=="utf-16le":
        return text.encode("utf-16le")
    raise ValueError(enc)

def recompile(project_dir, tsv_path, output_path, force=False):
    project_dir=Path(project_dir)
    tsv_path=Path(tsv_path)
    project=json.loads((project_dir/"project.json").read_text(encoding="utf-8"))
    original=project_dir/"original.bin"
    if not original.exists():
        raise FileNotFoundError("original.bin não encontrado.")
    data=bytearray(original.read_bytes())

    with tsv_path.open("r",encoding="utf-8",newline="") as f:
        rows=list(csv.DictReader(f,delimiter="\t"))

    changes=0
    errors=[]
    for row in rows:
        try:
            off=int(row["OFFSET"],10)
            length=int(row["LENGTH"],10)
            enc=row["ENCODING"]
            original_text=row["ORIGINAL"]
            translation=row.get("TRANSLATION",original_text)
            if translation is None or translation=="":
                translation=original_text
            # If unchanged, skip.
            if translation==original_text:
                continue
            encoded=encode_text(translation,enc)
            if len(encoded)>length and not force:
                errors.append(f"ID {row['ID']}: tradução maior ({len(encoded)} > {length} bytes)")
                continue
            if off<0 or off+length>len(data):
                errors.append(f"ID {row['ID']}: offset fora do arquivo")
                continue
            if len(encoded)>length:
                # force still cannot overwrite adjacent data safely.
                errors.append(f"ID {row['ID']}: excede campo; force não permite overflow.")
                continue
            data[off:off+length]=encoded + b"\0"*(length-len(encoded))
            changes+=1
        except Exception as e:
            errors.append(f"ID {row.get('ID','?')}: {e}")

    if errors:
        errfile=Path(output_path).with_suffix(".errors.txt")
        errfile.write_text("\n".join(errors),encoding="utf-8")
    Path(output_path).write_bytes(data)
    return changes, errors, sha256(bytes(data))

class App:
    def __init__(self,root):
        self.root=root
        root.title("Wild Arms Alter Code: F - Text Extractor / Recompiler")
        root.geometry("900x620")
        root.minsize(780,520)

        main=ttk.Frame(root,padding=12); main.pack(fill="both",expand=True)
        ttk.Label(main,text="Wild Arms Alter Code: F",
                  font=("Segoe UI",18,"bold")).pack(anchor="w")
        ttk.Label(main,text="Extrator e recompilador seguro de textos do SLUS_209.37",
                  font=("Segoe UI",10)).pack(anchor="w",pady=(0,10))

        r=ttk.Frame(main); r.pack(fill="x",pady=3)
        ttk.Label(r,text="SLUS:",width=14).pack(side="left")
        self.src=tk.StringVar(value="")
        ttk.Entry(r,textvariable=self.src).pack(side="left",fill="x",expand=True)
        ttk.Button(r,text="Abrir...",command=self.open_src).pack(side="left",padx=4)

        r=ttk.Frame(main); r.pack(fill="x",pady=3)
        ttk.Label(r,text="Projeto:",width=14).pack(side="left")
        self.proj=tk.StringVar(value="")
        ttk.Entry(r,textvariable=self.proj).pack(side="left",fill="x",expand=True)
        ttk.Button(r,text="Escolher...",command=self.choose_proj).pack(side="left",padx=4)

        r=ttk.Frame(main); r.pack(fill="x",pady=(10,4))
        ttk.Button(r,text="1 - EXTRAIR TEXTOS",command=self.extract).pack(side="left",padx=(0,5))
        ttk.Button(r,text="2 - ABRIR TSV",command=self.open_tsv).pack(side="left",padx=5)
        ttk.Button(r,text="3 - RECOMPILAR",command=self.compile).pack(side="left",padx=5)
        ttk.Button(r,text="Sobre",command=self.about).pack(side="right")

        ttk.Label(main,text="Fluxo: extraia → edite texts.tsv no Excel/LibreOffice/Bloco de Notas → recompile.",
                  wraplength=850).pack(anchor="w",pady=8)

        self.log=tk.Text(main,wrap="word")
        self.log.pack(fill="both",expand=True)
        self.log.insert("end",
            "IMPORTANTE\n\n"
            "O modo seguro só altera textos que cabem no campo original. "
            "Isso preserva offsets e ponteiros do SLUS.\n\n"
            "Se o diálogo principal não aparecer no texts.tsv, ele está em "
            "formato codificado/compactado próprio do jogo e será necessário "
            "um parser específico antes de fazer uma tradução completa.\n"
        )

    def open_src(self):
        p=filedialog.askopenfilename(title="Selecione SLUS_209.37",filetypes=[("Todos","*.*")])
        if p:
            self.src.set(p)
            self.proj.set(str(Path(p).parent/(Path(p).stem+"_TEXT_PROJECT")))

    def choose_proj(self):
        p=filedialog.askdirectory(title="Pasta do projeto")
        if p: self.proj.set(p)

    def extract(self):
        src=self.src.get().strip()
        if not src or not os.path.isfile(src):
            messagebox.showerror("Erro","Selecione o SLUS_209.37.")
            return
        out=self.proj.get().strip() or str(Path(src).parent/(Path(src).stem+"_TEXT_PROJECT"))
        self.proj.set(out)
        try:
            n,report=extract_project(src,out)
            self.log.delete("1.0","end")
            self.log.insert("end","\n".join(report)+f"\n\nProjeto criado em:\n{out}\n\nEntradas encontradas: {n}")
            messagebox.showinfo("Concluído",f"Extração concluída.\n{n} entradas encontradas.")
        except Exception as e:
            messagebox.showerror("Erro",str(e))

    def open_tsv(self):
        p=filedialog.askopenfilename(title="Abrir texts.tsv",filetypes=[("TSV","*.tsv"),("Todos","*.*")])
        if p:
            try:
                os.startfile(p)
            except Exception:
                messagebox.showinfo("Arquivo",p)

    def compile(self):
        proj=self.proj.get().strip()
        if not proj or not os.path.isdir(proj):
            messagebox.showerror("Erro","Selecione a pasta do projeto.")
            return
        tsv=Path(proj)/"texts.tsv"
        if not tsv.exists():
            tsv=filedialog.askopenfilename(title="Selecione texts.tsv",filetypes=[("TSV","*.tsv")])
        if not tsv:
            return
        out=filedialog.asksaveasfilename(title="Salvar SLUS recompilado",
                                         defaultextension=".37",
                                         initialfile="SLUS_209.37_PTBR",
                                         filetypes=[("Executável","*.*")])
        if not out: return
        try:
            changes,errors,h=recompile(proj,tsv,out)
            msg=f"Recompilação concluída.\nAlterações: {changes}\nSHA-256: {h}"
            if errors:
                msg+=f"\n\nNão aplicadas: {len(errors)}\nVeja:\n{Path(out).with_suffix('.errors.txt')}"
            self.log.delete("1.0","end"); self.log.insert("end",msg)
            messagebox.showwarning("Recompilado",msg) if errors else messagebox.showinfo("Recompilado",msg)
        except Exception as e:
            messagebox.showerror("Erro",str(e))

    def about(self):
        messagebox.showinfo("Sobre",
            "Wild Arms Alter Code: F TextTool\n\n"
            "Extrai candidatos de texto e recompila alterações in-place.\n"
            "Não modifica offsets nem ponteiros.\n\n"
            "Para tradução completa, o formato interno do diálogo precisa ser identificado.")

def main():
    root=tk.Tk()
    App(root)
    root.mainloop()

if __name__=="__main__":
    main()
