"""
Attention Guard v3  (Windows)
-----------------------------
Runs in background. Camera is always ON.

ALERTS - each one plays a CONTINUOUS siren (no gaps) and shows a red message
on screen. The siren keeps playing until the problem is gone:
  1. PHONE   - a phone is seen in the camera
  2. AWAY    - you left the screen / face not visible
  3. EYES    - eyes closed for a while (sleepy)
  4. IDLE    - no mouse/keyboard activity for 1 minute

SMART PARTS:
  * Typing on keyboard = you are awake and present, so no sleepy/away alert.
  * Looking down at keyboard gets extra grace time (no false alarm).
  * Alerts are "latched": the sound does not stop and start again because of
    a tiny detection flicker. It stops only after the problem is really gone.
  * Small live camera window at bottom-left corner:
        - green box on face
        - 2 red dots on your eyes when eyes are closed
        - "FACE NOT DETECTED" when you move away from the camera
        - orange box on a phone
  * Only the TIME of the last key press is stored, never what you type.

Install once:
    python -m pip install "opencv-python<5" pynput

Run:   python attention_guard.py
Quit:  press Ctrl+Alt+Q   (or close terminal / End task in Task Manager)

First run downloads a small phone-detection model (about 25 MB) into a
"models" folder next to this file. Internet is needed only that one time.
"""

import math
import os
import queue
import tempfile
import threading
import time
import tkinter as tk
import urllib.request
import wave

import cv2
import numpy as np
import winsound
from pynput import mouse, keyboard

# ======================= SETTINGS (change as you like) =======================
AWAY_SECONDS = 3         # face missing this long -> AWAY alert
LOOK_DOWN_GRACE = 8      # extra time allowed if you were looking down (keyboard)
DROWSY_SECONDS = 2.0     # eyes closed this long -> EYES alert
IDLE_SECONDS = 60        # no mouse/keyboard this long -> IDLE alert
TYPING_HOLD = 4          # seconds after a key press that count as "typing"
CLEAR_DELAY = 1.5        # alert/sound stops only after problem gone this long
CAMERA_INDEX = 0

SHOW_PREVIEW = True      # small live camera window at bottom-left
PREVIEW_W, PREVIEW_H = 400, 300

PHONE_DETECTION = True
PHONE_CONF = 0.25        # lower = detects more (but more false alarms)
PHONE_CHECK_EVERY = 0.25 # seconds between phone checks
# =============================================================================

MESSAGES = {
    "phone": "Phone detected! Put it down and focus.",
    "away": "You left the screen! Please come back.",
    "eyes": "Your eyes are closing! Stay awake!",
    "idle": "No activity for 1 minute! Get back to work!",
}
# two-tone continuous siren per alert (frequencies must be even numbers)
SIREN = {
    "phone": (1000, 1400),
    "away": (700, 900),
    "eyes": (600, 800),
    "idle": (500, 700),
}

state = {
    "last_mouse": time.time(),
    "last_key": 0.0,
    "running": True,
}
ui_queue = queue.Queue()

# ------------------------- main window (hidden) ------------------------------
root = tk.Tk()
root.withdraw()
SCREEN_W = root.winfo_screenwidth()
SCREEN_H = root.winfo_screenheight()


# ------------------------------- sound ---------------------------------------
# Each siren is a 1-second WAV that loops forever with no silence between
# loops, so the sound is truly continuous until we stop it.
SOUND_DIR = os.path.join(tempfile.gettempdir(), "attention_guard_sounds")
os.makedirs(SOUND_DIR, exist_ok=True)
SIREN_FILES = {}


def write_siren(path, f1, f2, volume=0.9):
    rate = 44100
    half = rate // 2
    t = np.arange(half) / rate
    wave_data = np.concatenate(
        [np.sin(2 * np.pi * f * t) for f in (f1, f2)])
    pcm = (wave_data * 32767 * volume).astype("<i2").tobytes()
    with wave.open(path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        wf.writeframes(pcm)


for _kind, (_f1, _f2) in SIREN.items():
    _path = os.path.join(SOUND_DIR, _kind + ".wav")
    write_siren(_path, _f1, _f2)
    SIREN_FILES[_kind] = _path

sound_kind = None


def start_sound(kind):
    """Start looping siren (does nothing if the same siren is already on)."""
    global sound_kind
    if sound_kind == kind:
        return
    try:
        winsound.PlaySound(
            SIREN_FILES[kind],
            winsound.SND_FILENAME | winsound.SND_ASYNC | winsound.SND_LOOP)
        sound_kind = kind
        print("ALERT:", kind)
    except Exception as e:
        print("Sound error:", e)


def stop_sound():
    global sound_kind
    if sound_kind is not None:
        try:
            winsound.PlaySound(None, winsound.SND_PURGE)
        except Exception:
            pass
        sound_kind = None


# short start-up sound: if you hear this, your speaker/volume is fine
threading.Thread(
    target=lambda: winsound.PlaySound(SIREN_FILES["idle"],
                                      winsound.SND_FILENAME),
    daemon=True).start()


# ------------------------- mouse / keyboard watchers -------------------------
def touch_mouse(*_a):
    state["last_mouse"] = time.time()


def touch_key(*_a):
    state["last_key"] = time.time()  # only time is saved, not the key


def quit_app():
    state["running"] = False


mouse.Listener(on_move=touch_mouse, on_click=touch_mouse,
               on_scroll=touch_mouse).start()
keyboard.Listener(on_press=touch_key).start()
keyboard.GlobalHotKeys({"<ctrl>+<alt>+q": quit_app}).start()


# --------------------------- phone detector (YOLO) ---------------------------
MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")
MODEL_FILES = {
    "yolov4-tiny.cfg":
        "https://raw.githubusercontent.com/AlexeyAB/darknet/master/cfg/yolov4-tiny.cfg",
    "yolov4-tiny.weights":
        "https://github.com/AlexeyAB/darknet/releases/download/darknet_yolo_v4_pre/yolov4-tiny.weights",
}
PHONE_CLASS = 67  # "cell phone" in COCO


class PhoneDetector:
    def __init__(self):
        self.net = None
        self.out_names = None
        self.status = "loading"
        if PHONE_DETECTION:
            threading.Thread(target=self._load, daemon=True).start()
        else:
            self.status = "off"

    def _load(self):
        try:
            os.makedirs(MODEL_DIR, exist_ok=True)
            for name, url in MODEL_FILES.items():
                path = os.path.join(MODEL_DIR, name)
                if not os.path.exists(path):
                    part = path + ".part"
                    urllib.request.urlretrieve(url, part)
                    os.replace(part, path)
            net = cv2.dnn.readNetFromDarknet(
                os.path.join(MODEL_DIR, "yolov4-tiny.cfg"),
                os.path.join(MODEL_DIR, "yolov4-tiny.weights"))
            net.setPreferableBackend(cv2.dnn.DNN_BACKEND_OPENCV)
            net.setPreferableTarget(cv2.dnn.DNN_TARGET_CPU)
            self.out_names = net.getUnconnectedOutLayersNames()
            self.net = net
            self.status = "on"
        except Exception as e:  # no internet / blocked
            print("Phone model could not load:", e)
            self.status = "off (download failed)"

    def detect(self, img):
        """Returns (list of (x, y, w, h, conf) phones, best phone score)."""
        if self.net is None:
            return [], 0.0
        H, W = img.shape[:2]
        blob = cv2.dnn.blobFromImage(img, 1 / 255.0, (416, 416),
                                     swapRB=True, crop=False)
        self.net.setInput(blob)
        outs = self.net.forward(self.out_names)
        boxes, confs = [], []
        best = 0.0
        for out in outs:
            scores = out[:, 4] * out[:, 5 + PHONE_CLASS]
            best = max(best, float(scores.max()))
            for i in np.where(scores >= PHONE_CONF)[0]:
                det = out[i]
                cx, cy = det[0] * W, det[1] * H
                bw, bh = det[2] * W, det[3] * H
                boxes.append([int(cx - bw / 2), int(cy - bh / 2),
                              int(bw), int(bh)])
                confs.append(float(scores[i]))
        result = []
        if boxes:
            keep = cv2.dnn.NMSBoxes(boxes, confs, PHONE_CONF, 0.4)
            for i in np.array(keep).flatten():
                x, y, w, h = boxes[int(i)]
                result.append((x, y, w, h, confs[int(i)]))
        return result, best


# ------------------------------ camera worker --------------------------------
WIN = "Attention Guard"


def put_text(img, text, org, scale=0.6, color=(255, 255, 255), thick=2):
    cv2.putText(img, text, org, cv2.FONT_HERSHEY_SIMPLEX, scale,
                (0, 0, 0), thick + 2, cv2.LINE_AA)
    cv2.putText(img, text, org, cv2.FONT_HERSHEY_SIMPLEX, scale,
                color, thick, cv2.LINE_AA)


def camera_worker():
    face_cascade = cv2.CascadeClassifier(
        cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
    eye_glasses = cv2.CascadeClassifier(
        cv2.data.haarcascades + "haarcascade_eye_tree_eyeglasses.xml")
    eye_plain = cv2.CascadeClassifier(
        cv2.data.haarcascades + "haarcascade_eye.xml")
    phone_det = PhoneDetector()

    cap = cv2.VideoCapture(CAMERA_INDEX)
    if not cap.isOpened():
        ui_queue.put(("show", "Camera could not be opened!"))
        return

    if SHOW_PREVIEW:
        cv2.namedWindow(WIN, cv2.WINDOW_AUTOSIZE)
        cv2.moveWindow(WIN, 0, max(0, SCREEN_H - PREVIEW_H - 90))
        try:
            cv2.setWindowProperty(WIN, cv2.WND_PROP_TOPMOST, 1)
        except Exception:
            pass

    FW, FH = 480, 360
    now = time.time()
    last_face_seen = now
    last_eyes_open = now
    last_face_looking_down = False
    base_cy = None
    closed_frames = 0
    phone_hits = 0
    phone_last_seen = 0.0
    phone_boxes = []
    phone_best = 0.0
    last_phone_check = 0.0
    last_raw_time = 0.0
    active_kind = None
    current_kind = None

    while state["running"]:
        ok, frame = cap.read()
        if not ok:
            time.sleep(0.2)
            continue

        frame = cv2.flip(frame, 1)  # mirror view
        small = cv2.resize(frame, (FW, FH))
        gray = cv2.equalizeHist(cv2.cvtColor(small, cv2.COLOR_BGR2GRAY))
        now = time.time()

        typing = (now - state["last_key"]) < TYPING_HOLD
        last_activity = max(state["last_mouse"], state["last_key"])

        # ---------------- face + eyes ----------------
        face_present = False
        eyes_ok = True
        looking_down = False
        face_box = None

        faces = face_cascade.detectMultiScale(gray, 1.2, 5, minSize=(80, 80))
        if len(faces) > 0:
            face_present = True
            x, y, w, h = max(faces, key=lambda f: f[2] * f[3])
            face_box = (x, y, w, h)
            cy = (y + h / 2) / FH

            if base_cy is not None:
                # face center moved clearly down = head tilted down
                looking_down = cy > base_cy + 0.08

            roi = gray[y:y + int(h * 0.6), x:x + w]
            eyes = eye_glasses.detectMultiScale(roi, 1.1, 3, minSize=(18, 18))
            if len(eyes) == 0:
                eyes = eye_plain.detectMultiScale(roi, 1.1, 4, minSize=(18, 18))
            eyes_ok = len(eyes) > 0

            if eyes_ok and not looking_down:
                base_cy = cy if base_cy is None else 0.98 * base_cy + 0.02 * cy

            last_face_seen = now
            last_face_looking_down = looking_down

        closed_frames = closed_frames + 1 if (face_present and not eyes_ok) else 0

        # eyes timer: reset whenever we should NOT judge eyes
        if (not face_present) or eyes_ok or looking_down or typing:
            last_eyes_open = now

        # typing means you are sitting at the laptop
        if typing:
            last_face_seen = now

        away_limit = LOOK_DOWN_GRACE if last_face_looking_down else AWAY_SECONDS
        away = (now - last_face_seen) >= away_limit

        # ---------------- phone ----------------
        if phone_det.net is not None and now - last_phone_check >= PHONE_CHECK_EVERY:
            last_phone_check = now
            fh_, fw_ = frame.shape[:2]
            boxes, phone_best = phone_det.detect(frame)
            sx, sy = FW / fw_, FH / fh_
            phone_boxes = [(int(x * sx), int(y * sy), int(w * sx),
                            int(h * sy), c) for (x, y, w, h, c) in boxes]
            if phone_boxes:
                phone_hits += 1
            else:
                phone_hits = 0
            if phone_hits >= 2:  # seen twice in a row = real
                phone_last_seen = now
        phone_present = (now - phone_last_seen) < 2.0

        # ---------------- decide alert ----------------
        raw_kind = None
        if phone_present:
            raw_kind = "phone"
        elif away:
            raw_kind = "away"
        elif now - last_eyes_open >= DROWSY_SECONDS:
            raw_kind = "eyes"
        elif now - last_activity >= IDLE_SECONDS:
            raw_kind = "idle"

        # latch: keep the alert (and sound) until problem is gone for a while
        if raw_kind:
            last_raw_time = now
            active_kind = raw_kind
        elif active_kind and now - last_raw_time >= CLEAR_DELAY:
            active_kind = None
        kind = active_kind

        if kind:
            if kind != current_kind:
                ui_queue.put(("show", MESSAGES[kind]))
                current_kind = kind
            start_sound(kind)          # continuous siren
        elif current_kind is not None:
            ui_queue.put(("hide", ""))
            stop_sound()
            current_kind = None

        # ---------------- live preview ----------------
        if SHOW_PREVIEW:
            view = small.copy()

            if face_box:
                x, y, w, h = face_box
                cv2.rectangle(view, (x, y), (x + w, y + h), (0, 200, 0), 2)
                if closed_frames >= 3 and not looking_down:
                    ey = int(y + 0.40 * h)
                    for ex in (int(x + 0.30 * w), int(x + 0.70 * w)):
                        cv2.circle(view, (ex, ey), 7, (0, 0, 255), -1)
                    put_text(view, "EYES CLOSED", (x, max(20, y - 8)),
                             0.6, (0, 0, 255))

            for (x, y, w, h, c) in phone_boxes:
                cv2.rectangle(view, (x, y), (x + w, y + h), (0, 140, 255), 3)
                put_text(view, "PHONE", (x, max(20, y - 8)), 0.7, (0, 140, 255))

            if not face_present and (now - last_face_seen) >= 1.0:
                put_text(view, "FACE NOT DETECTED", (50, FH // 2),
                         0.9, (0, 0, 255), 2)

            if kind:
                band, label = (0, 0, 200), kind.upper() + " ALERT"
            elif looking_down and face_present:
                band, label = (0, 140, 200), "LOOKING DOWN"
            else:
                band, label = (0, 120, 0), "OK"
            cv2.rectangle(view, (0, 0), (FW, 30), band, -1)
            put_text(view, label, (8, 22), 0.7)
            put_text(view, "Phone detection: %s  score %.2f"
                     % (phone_det.status, phone_best),
                     (8, FH - 10), 0.5, (255, 255, 255), 1)

            cv2.imshow(WIN, cv2.resize(view, (PREVIEW_W, PREVIEW_H)))
            cv2.waitKey(1)

        time.sleep(0.02)

    stop_sound()
    cap.release()
    cv2.destroyAllWindows()


# ------------------------- on-screen alert popup -----------------------------
popup = tk.Toplevel(root)
popup.overrideredirect(True)
popup.attributes("-topmost", True)
popup.configure(bg="#b00020")
label = tk.Label(popup, text="", font=("Arial", 26, "bold"),
                 fg="white", bg="#b00020", padx=30, pady=20)
label.pack()
popup.withdraw()


def place_popup():
    popup.update_idletasks()
    w, h = popup.winfo_reqwidth(), popup.winfo_reqheight()
    popup.geometry(f"{w}x{h}+{(SCREEN_W - w) // 2}+60")


def poll_ui():
    try:
        while True:
            action, text = ui_queue.get_nowait()
            if action == "show":
                label.config(text=text)
                place_popup()
                popup.deiconify()
                popup.lift()
            else:
                popup.withdraw()
    except queue.Empty:
        pass

    if not state["running"]:
        root.destroy()
        return
    root.after(200, poll_ui)


threading.Thread(target=camera_worker, daemon=True).start()
root.after(200, poll_ui)
root.mainloop()
