"""Make small copies of the CRM screenshots (screenshots\\small) and print their sizes.
With an argument (a file name), prints that small file as base64."""
import base64
import os
import sys

from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
src = os.path.join(HERE, "screenshots")
dst = os.path.join(src, "small")
os.makedirs(dst, exist_ok=True)

if len(sys.argv) > 1:
    data = open(os.path.join(dst, sys.argv[1]), "rb").read()
    text = base64.b64encode(data).decode()
    for i in range(0, len(text), 4000):
        print(text[i:i + 4000])
    sys.exit(0)

for name in sorted(os.listdir(src)):
    if not name.endswith(".png"):
        continue
    img = Image.open(os.path.join(src, name)).convert("RGB")
    w, h = img.size
    scale = min(1.0, 1100 / w)
    if scale < 1:
        img = img.resize((int(w * scale), int(h * scale)), Image.LANCZOS)
    small = img.quantize(colors=32, method=Image.MEDIANCUT)
    path = os.path.join(dst, name)
    small.save(path, optimize=True)
    print(name, img.size, os.path.getsize(path))
