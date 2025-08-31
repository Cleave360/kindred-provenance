# Check for meta data in bash

# Show all metadata (works for PNG/JPG/HEIC/etc.)
exiftool -a -G1 -s your_image.png

# PNG text chunks only (Pillow-ish quick peek)
python3 - <<'PY'
from PIL import Image; import sys, json
im=Image.open(sys.argv[1]); print(json.dumps(im.info, indent=2, ensure_ascii=False))
PY your_image.png
