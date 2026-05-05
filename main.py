"""
Encryption Tool - AES/RSA File Encryption GUI
==============================================
A modern Tkinter-based GUI for encrypting and decrypting files
using AES-256-GCM or Hybrid RSA+AES encryption.
"""

import os
import sys
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading

from encryption.aes_handler import AESHandler
from encryption.rsa_handler import RSAHandler

# ─── Color Palette ───────────────────────────────────────────────
BG_DARK = "#0f0f1a"
BG_CARD = "#1a1a2e"
BG_INPUT = "#16213e"
ACCENT = "#00d2ff"
ACCENT_HOVER = "#00b4d8"
ACCENT_2 = "#7b2ff7"
TEXT_PRIMARY = "#e0e0e0"
TEXT_SECONDARY = "#8892a4"
SUCCESS = "#00c853"
ERROR = "#ff5252"
BORDER = "#2a2a4a"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR = os.path.join(BASE_DIR, "keys")
OUTPUT_DIR = os.path.join(BASE_DIR, "output")


class EncryptionApp:
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 CryptVault — AES / RSA Encryption Tool")
        self.root.geometry("820x720")
        self.root.configure(bg=BG_DARK)
        self.root.resizable(False, False)

        self.selected_file = tk.StringVar(value="")
        self.enc_type = tk.StringVar(value="AES")
        self.status_text = tk.StringVar(value="Ready")
        self.key_path_var = tk.StringVar(value="")

        os.makedirs(KEYS_DIR, exist_ok=True)
        os.makedirs(OUTPUT_DIR, exist_ok=True)

        self._build_styles()
        self._build_ui()

    # ── Styles ────────────────────────────────────────────────────
    def _build_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("Dark.TFrame", background=BG_DARK)
        style.configure("Title.TLabel", background=BG_DARK, foreground=ACCENT,
                         font=("Helvetica", 22, "bold"))
        style.configure("Subtitle.TLabel", background=BG_DARK,
                         foreground=TEXT_SECONDARY, font=("Helvetica", 11))
        style.configure("Card.TLabel", background=BG_CARD,
                         foreground=TEXT_PRIMARY, font=("Helvetica", 11))
        style.configure("CardHead.TLabel", background=BG_CARD,
                         foreground=ACCENT, font=("Helvetica", 13, "bold"))
        style.configure("Status.TLabel", background=BG_DARK,
                         foreground=SUCCESS, font=("Helvetica", 10))
        style.configure("Accent.TButton", background=ACCENT, foreground="#000",
                         font=("Helvetica", 11, "bold"), borderwidth=0)
        style.map("Accent.TButton",
                   background=[("active", ACCENT_HOVER)])
        style.configure("Secondary.TButton", background=BG_INPUT,
                         foreground=TEXT_PRIMARY, font=("Helvetica", 10),
                         borderwidth=1)
        style.map("Secondary.TButton",
                   background=[("active", BORDER)])
        style.configure("Accent.TRadiobutton", background=BG_CARD,
                         foreground=TEXT_PRIMARY, font=("Helvetica", 11),
                         indicatorcolor=ACCENT)
        style.map("Accent.TRadiobutton",
                   background=[("active", BG_CARD)])

    # ── UI Layout ─────────────────────────────────────────────────
    def _build_ui(self):
        # Header
        hdr = ttk.Frame(self.root, style="Dark.TFrame")
        hdr.pack(fill="x", padx=30, pady=(24, 4))
        ttk.Label(hdr, text="🔐  CryptVault", style="Title.TLabel").pack(anchor="w")
        ttk.Label(hdr, text="Secure file encryption with AES-256-GCM & RSA-2048 hybrid",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(2, 0))

        # ── File Selection Card ───────────────────────────────────
        card1 = self._card("📁  Select File")
        row = ttk.Frame(card1, style="Card.TFrame")
        row.pack(fill="x", pady=(6, 0))

        self.file_entry = tk.Entry(row, textvariable=self.selected_file,
                                   bg=BG_INPUT, fg=TEXT_PRIMARY,
                                   insertbackground=TEXT_PRIMARY,
                                   font=("Helvetica", 10), bd=0,
                                   highlightthickness=1,
                                   highlightcolor=ACCENT,
                                   highlightbackground=BORDER)
        self.file_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        ttk.Button(row, text="Browse", style="Secondary.TButton",
                   command=self._browse_file).pack(side="right")

        self.file_info = ttk.Label(card1, text="No file selected",
                                   style="Card.TLabel")
        self.file_info.pack(anchor="w", pady=(6, 0))

        # ── Encryption Type Card ──────────────────────────────────
        card2 = self._card("⚙️  Encryption Type")
        rframe = ttk.Frame(card2, style="Card.TFrame")
        rframe.pack(anchor="w", pady=(4, 0))
        ttk.Radiobutton(rframe, text="AES-256-GCM  (Symmetric)",
                         variable=self.enc_type, value="AES",
                         style="Accent.TRadiobutton").pack(side="left", padx=(0, 24))
        ttk.Radiobutton(rframe, text="RSA-2048 + AES  (Hybrid / Asymmetric)",
                         variable=self.enc_type, value="RSA",
                         style="Accent.TRadiobutton").pack(side="left")

        # ── Key Management Card ───────────────────────────────────
        card3 = self._card("🔑  Key Management")
        kr = ttk.Frame(card3, style="Card.TFrame")
        kr.pack(fill="x", pady=(4, 0))
        self.key_entry = tk.Entry(kr, textvariable=self.key_path_var,
                                  bg=BG_INPUT, fg=TEXT_PRIMARY,
                                  insertbackground=TEXT_PRIMARY,
                                  font=("Helvetica", 10), bd=0,
                                  highlightthickness=1,
                                  highlightcolor=ACCENT,
                                  highlightbackground=BORDER)
        self.key_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        ttk.Button(kr, text="Browse Key", style="Secondary.TButton",
                   command=self._browse_key).pack(side="right")

        kb = ttk.Frame(card3, style="Card.TFrame")
        kb.pack(fill="x", pady=(8, 0))
        ttk.Button(kb, text="Generate New Key", style="Accent.TButton",
                   command=self._generate_key).pack(side="left", padx=(0, 10))
        self.key_info = ttk.Label(kb, text="Generate or load an existing key",
                                  style="Card.TLabel")
        self.key_info.pack(side="left")

        # ── Action Buttons ────────────────────────────────────────
        card4 = self._card("🚀  Actions")
        abtn = ttk.Frame(card4, style="Card.TFrame")
        abtn.pack(fill="x", pady=(4, 0))
        ttk.Button(abtn, text="🔒  Encrypt File", style="Accent.TButton",
                   command=lambda: self._run_task("encrypt")).pack(
                       side="left", ipadx=18, ipady=4, padx=(0, 12))
        ttk.Button(abtn, text="🔓  Decrypt File", style="Accent.TButton",
                   command=lambda: self._run_task("decrypt")).pack(
                       side="left", ipadx=18, ipady=4)

        # ── Status Bar ────────────────────────────────────────────
        sf = ttk.Frame(self.root, style="Dark.TFrame")
        sf.pack(fill="x", padx=30, pady=(16, 20))
        ttk.Label(sf, text="Status:", style="Subtitle.TLabel").pack(side="left")
        self.status_lbl = ttk.Label(sf, textvariable=self.status_text,
                                    style="Status.TLabel")
        self.status_lbl.pack(side="left", padx=(6, 0))

    def _card(self, title):
        wrapper = ttk.Frame(self.root, style="Dark.TFrame")
        wrapper.pack(fill="x", padx=30, pady=(14, 0))
        card = ttk.Frame(wrapper, style="Card.TFrame", padding=16)
        card.pack(fill="x")
        ttk.Label(card, text=title, style="CardHead.TLabel").pack(anchor="w")
        return card

    # ── File Browse ───────────────────────────────────────────────
    def _browse_file(self):
        path = filedialog.askopenfilename(title="Select a file")
        if path:
            self.selected_file.set(path)
            size = os.path.getsize(path)
            label = f"{size:,} bytes" if size < 1_048_576 else f"{size/1_048_576:.2f} MB"
            self.file_info.config(text=f"{os.path.basename(path)}  —  {label}")

    def _browse_key(self):
        path = filedialog.askopenfilename(title="Select key file",
                                          initialdir=KEYS_DIR)
        if path:
            self.key_path_var.set(path)
            self.key_info.config(text=f"Loaded: {os.path.basename(path)}")

    # ── Key Generation ────────────────────────────────────────────
    def _generate_key(self):
        enc = self.enc_type.get()
        try:
            if enc == "AES":
                key = AESHandler.generate_key()
                kp = os.path.join(KEYS_DIR, "aes_key.key")
                AESHandler.save_key(key, kp)
                self.key_path_var.set(kp)
                self.key_info.config(text=f"AES key saved → {os.path.basename(kp)}")
            else:
                priv, pub = RSAHandler.generate_key_pair()
                priv_p = os.path.join(KEYS_DIR, "rsa_private.pem")
                pub_p = os.path.join(KEYS_DIR, "rsa_public.pem")
                RSAHandler.save_private_key(priv, priv_p)
                RSAHandler.save_public_key(pub, pub_p)
                self.key_path_var.set(priv_p)
                self.key_info.config(
                    text=f"RSA pair saved → {os.path.basename(priv_p)}, "
                         f"{os.path.basename(pub_p)}")
            self._set_status("Key generated successfully ✓", SUCCESS)
        except Exception as e:
            self._set_status(f"Key generation failed: {e}", ERROR)

    # ── Encrypt / Decrypt ─────────────────────────────────────────
    def _run_task(self, action):
        fpath = self.selected_file.get()
        kpath = self.key_path_var.get()
        if not fpath or not os.path.isfile(fpath):
            messagebox.showwarning("No file", "Please select a valid file first.")
            return
        if not kpath or not os.path.isfile(kpath):
            messagebox.showwarning("No key", "Please generate or select a key first.")
            return
        self._set_status("Processing…", ACCENT)
        threading.Thread(target=self._task_worker, args=(action, fpath, kpath),
                         daemon=True).start()

    def _task_worker(self, action, fpath, kpath):
        enc = self.enc_type.get()
        basename = os.path.basename(fpath)
        try:
            if enc == "AES":
                key = AESHandler.load_key(kpath)
                if action == "encrypt":
                    out = os.path.join(OUTPUT_DIR, basename + ".aes.enc")
                    AESHandler.encrypt_file(fpath, out, key)
                else:
                    out = os.path.join(OUTPUT_DIR, "decrypted_" + basename.replace(".aes.enc", ""))
                    AESHandler.decrypt_file(fpath, out, key)
            else:  # RSA hybrid
                if action == "encrypt":
                    # For encryption we need the public key
                    pub_path = kpath.replace("private", "public")
                    if not os.path.exists(pub_path):
                        pub_path = kpath  # user may have selected pub directly
                    pub_key = RSAHandler.load_public_key(pub_path)
                    out = os.path.join(OUTPUT_DIR, basename + ".rsa.enc")
                    RSAHandler.encrypt_file(fpath, out, pub_key)
                else:
                    priv_key = RSAHandler.load_private_key(kpath)
                    out = os.path.join(OUTPUT_DIR, "decrypted_" + basename.replace(".rsa.enc", ""))
                    RSAHandler.decrypt_file(fpath, out, priv_key)

            verb = "Encrypted" if action == "encrypt" else "Decrypted"
            self.root.after(0, self._set_status,
                            f"{verb} → {os.path.basename(out)} ✓", SUCCESS)
            self.root.after(0, lambda: messagebox.showinfo(
                "Success", f"{verb} successfully!\n\nSaved to:\n{out}"))
        except Exception as e:
            self.root.after(0, self._set_status, f"Error: {e}", ERROR)
            self.root.after(0, lambda: messagebox.showerror("Error", str(e)))

    def _set_status(self, msg, color=SUCCESS):
        self.status_text.set(msg)
        style = ttk.Style()
        style.configure("Status.TLabel", foreground=color)


def main():
    root = tk.Tk()
    EncryptionApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
