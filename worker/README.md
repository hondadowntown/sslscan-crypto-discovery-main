# Local Docker Python Worker (Standalone)

Yeh folder (`worker/`) bilkul standalone hai — isay aap kisi bhi local Windows/Linux system par copy karke chala sakte hain jahan **Docker** aur **Python 3** installed hon.

Baqi project (`backend/` aur `frontend/`) kahin bhi (e.g. `https://sslbackend.hati.pk`) deploy ho sakta hai.

## Kaise Kaam Karta Hai
1. User React UI par scan request bhejta hai → Deployed Node.js + MySQL API usay `Queued` save karti hai.
2. Yeh local Python worker har **2 minute (`POLL_INTERVAL=120`)** baad API check karta hai (`GET /api/worker/jobs`) ke koi naya kaam aaya hai ya nahi.
3. Kaam milte hi local Docker (`sslscan-local:2.2.3`) se scan run karta hai, 20 cryptographic fields + risk calculate karta hai, aur result wapas API (`POST /api/worker/results`) ko bhej deta hai.
4. UI par result show ho jata hai, aur Docker free hone par worker phir har 2 minute baad check karta rehta hai.

## Run Karne ka Tareeqa
1. [worker/.env](.env) mein apna deployed `SSLSCAN_API_URL` aur `WORKER_TOKEN` set karein.
2. Windows par `Start-Worker.bat` par double-click karein, ya terminal mein chalayein:
   ```powershell
   python worker.py
   ```
