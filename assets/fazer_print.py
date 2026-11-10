#!/usr/bin/env python3
"""Transforma a saída colorida do Vórtice (ANSI) num PNG para o README.
Uso: FORCE_COLOR=1 sudo ./vortice.sh ... | python3 assets/fazer_print.py saida.png "título da janela"
"""
import re
import sys

from PIL import Image, ImageDraw, ImageFont

FONTE = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
NEGRITO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
CORES = {"31": (248, 113, 113), "33": (251, 191, 36), "36": (56, 189, 248), "0": (226, 232, 240)}
FUNDO, BARRA = (15, 23, 42), (30, 41, 59)


def main():
    destino, titulo = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "vortice"
    linhas = sys.stdin.read().rstrip("\n").split("\n")
    tam, alt = 15, 21
    f, fb = ImageFont.truetype(FONTE, tam), ImageFont.truetype(NEGRITO, tam)
    largura = max(len(re.sub(r"\x1b\[[0-9;]*m", "", linha)) for linha in linhas)
    cw = f.getlength("M")
    W, H = int(cw * min(largura, 185) + 48), alt * len(linhas) + 70
    img = Image.new("RGB", (W, H), FUNDO)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 34], fill=BARRA)
    for i, c in enumerate([(248, 113, 113), (251, 191, 36), (74, 222, 128)]):
        d.ellipse([16 + i * 22, 11, 28 + i * 22, 23], fill=c)
    d.text((W / 2 - f.getlength(titulo) / 2, 8), titulo, font=f, fill=(148, 163, 184))
    y = 48
    for linha in linhas:
        x, cor, bold = 24, CORES["0"], False
        for parte in re.split(r"(\x1b\[[0-9;]*m)", linha):
            m = re.match(r"\x1b\[([0-9;]*)m", parte)
            if m:
                cods = m.group(1).split(";") if m.group(1) else ["0"]
                for c in cods:
                    if c == "0":
                        cor, bold = CORES["0"], False
                    elif c == "1":
                        bold = True
                    elif c in CORES:
                        cor = CORES[c]
                continue
            d.text((x, y), parte, font=fb if bold else f, fill=cor)
            x += cw * len(parte)
        y += alt
    img.save(destino)


if __name__ == "__main__":
    main()
