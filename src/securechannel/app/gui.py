"""SecureChannel GUI bonus demo using Tkinter."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .file_transfer import DEFAULT_CHUNK_SIZE, file_to_records, records_to_file
from ..protocol.constants import MSG_TYPE_FILE_CHUNK
from ..protocol.message_format import parse_header, parse_record
from ..protocol.secure_channel import SecureChannel


APP_TITLE = "SecureChannel GUI Bonus"


def make_demo_channels() -> tuple[SecureChannel, SecureChannel]:
    c2s_key = bytes.fromhex("00" * 32)
    s2c_key = bytes.fromhex("11" * 32)
    c2s_nonce = bytes.fromhex("22" * 12)
    s2c_nonce = bytes.fromhex("33" * 12)

    client = SecureChannel(
        None, b"client", b"server",
        c2s_key, s2c_key, c2s_nonce, s2c_nonce
    )

    server = SecureChannel(
        None, b"server", b"client",
        s2c_key, c2s_key, s2c_nonce, c2s_nonce
    )

    return client, server


class SecureChannelGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("980x680")
        self.root.minsize(900, 620)

        self.bg = "#0f172a"
        self.panel = "#111827"
        self.card = "#1f2937"
        self.accent = "#38bdf8"
        self.green = "#22c55e"
        self.yellow = "#f59e0b"
        self.purple = "#c084fc"
        self.text = "#e5e7eb"
        self.muted = "#9ca3af"

        self.root.configure(bg=self.bg)

        self.client, self.server = make_demo_channels()
        self.selected_file: Path | None = None

        self._configure_styles()
        self._build_layout()

    def _configure_styles(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "TNotebook",
            background=self.bg,
            borderwidth=0,
        )

        style.configure(
            "TNotebook.Tab",
            background=self.card,
            foreground=self.text,
            padding=(18, 10),
            font=("Arial", 12, "bold"),
        )

        style.map(
            "TNotebook.Tab",
            background=[("selected", self.accent)],
            foreground=[("selected", "#020617")],
        )

    def _build_layout(self) -> None:
        header = tk.Frame(self.root, bg=self.bg)
        header.pack(fill="x", padx=24, pady=(18, 10))

        tk.Label(
            header,
            text="SecureChannel",
            bg=self.bg,
            fg=self.accent,
            font=("Arial", 28, "bold"),
        ).pack(anchor="w")

        tk.Label(
            header,
            text="Encrypted chat, chunked file transfer, and tamper detection demo",
            bg=self.bg,
            fg=self.muted,
            font=("Arial", 13),
        ).pack(anchor="w", pady=(2, 0))

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=24, pady=16)

        self.chat_tab = tk.Frame(self.notebook, bg=self.panel)
        self.file_tab = tk.Frame(self.notebook, bg=self.panel)
        self.status_tab = tk.Frame(self.notebook, bg=self.panel)

        self.notebook.add(self.chat_tab, text="Secure Chat")
        self.notebook.add(self.file_tab, text="File Transfer")
        self.notebook.add(self.status_tab, text="Crypto Status")

        self._build_chat_tab()
        self._build_file_tab()
        self._build_status_tab()


    def _button(self, parent: tk.Widget, text: str, command, color: str | None = None) -> tk.Button:
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=color or self.accent,
            fg="#020617",
            activebackground=self.green,
            activeforeground="#020617",
            relief="flat",
            padx=16,
            pady=10,
            font=("Arial", 11, "bold"),
            cursor="hand2",
        )

    def _card_frame(self, parent: tk.Widget) -> tk.Frame:
        frame = tk.Frame(parent, bg=self.card, padx=16, pady=16)
        frame.pack(fill="x", padx=18, pady=10)
        return frame

    def _build_chat_tab(self) -> None:
        card = self._card_frame(self.chat_tab)

        tk.Label(
            card,
            text="Message to encrypt and send from client to server:",
            bg=self.card,
            fg=self.text,
            font=("Arial", 12, "bold"),
        ).pack(anchor="w")

        self.message_entry = tk.Entry(
            card,
            bg="#020617",
            fg=self.text,
            insertbackground=self.text,
            relief="flat",
            font=("Arial", 13),
        )
        self.message_entry.pack(fill="x", pady=(8, 12), ipady=10)
        self.message_entry.insert(0, "Hello from SecureChannel GUI")

        controls = tk.Frame(card, bg=self.card)
        controls.pack(fill="x")

        self._button(controls, "Encrypt + Deliver", self._send_client_message).pack(side="left", padx=(0, 10))
        self._button(controls, "Server Reply", self._send_server_reply, self.green).pack(side="left", padx=(0, 10))
        self._button(controls, "Tamper Test", self._tamper_test, self.yellow).pack(side="left", padx=(0, 10))
        self._button(controls, "Reset Demo", self._reset_chat, self.purple).pack(side="left")

        log_card = self._card_frame(self.chat_tab)

        tk.Label(
            log_card,
            text="SecureChannel Log",
            bg=self.card,
            fg=self.text,
            font=("Arial", 12, "bold"),
        ).pack(anchor="w")

        self.chat_log = tk.Text(
            log_card,
            height=18,
            bg="#020617",
            fg=self.text,
            insertbackground=self.text,
            relief="flat",
            font=("Menlo", 11),
            wrap="word",
        )
        self.chat_log.pack(fill="both", expand=True, pady=(8, 0))
        self._log("GUI ready. Use the buttons to demonstrate encryption, decryption, and tamper detection.")        
    def _build_file_tab(self) -> None:
        card = self._card_frame(self.file_tab)

        tk.Label(
            card,
            text="Chunked File Transfer Bonus",
            bg=self.card,
            fg=self.accent,
            font=("Arial", 17, "bold"),
        ).pack(anchor="w")

        tk.Label(
            card,
            text=(
                "Select a file. The GUI splits it into chunks, encrypts each chunk as a "
                "SecureChannel record, then decrypts and rebuilds it in gui_received/."
            ),
            bg=self.card,
            fg=self.muted,
            font=("Arial", 12),
            wraplength=850,
            justify="left",
        ).pack(anchor="w", pady=(6, 14))

        self.file_label = tk.Label(
            card,
            text="No file selected",
            bg="#020617",
            fg=self.text,
            font=("Arial", 11),
            anchor="w",
            padx=12,
            pady=10,
        )
        self.file_label.pack(fill="x", pady=(0, 12))

        controls = tk.Frame(card, bg=self.card)
        controls.pack(fill="x")

        tk.Label(
            controls,
            text="Chunk size:",
            bg=self.card,
            fg=self.text,
            font=("Arial", 11, "bold"),
        ).pack(side="left")

        self.chunk_entry = tk.Entry(
            controls,
            width=10,
            bg="#020617",
            fg=self.text,
            insertbackground=self.text,
            relief="flat",
            font=("Arial", 11),
        )
        self.chunk_entry.pack(side="left", padx=(8, 14), ipady=7)
        self.chunk_entry.insert(0, str(DEFAULT_CHUNK_SIZE))

        self._button(controls, "Choose File", self._choose_file).pack(side="left", padx=(0, 10))
        self._button(controls, "Run File Transfer Demo", self._run_file_transfer, self.green).pack(side="left")

        result_card = self._card_frame(self.file_tab)

        tk.Label(
            result_card,
            text="File Transfer Result",
            bg=self.card,
            fg=self.text,
            font=("Arial", 12, "bold"),
        ).pack(anchor="w")

        self.file_log = tk.Text(
            result_card,
            height=14,
            bg="#020617",
            fg=self.text,
            insertbackground=self.text,
            relief="flat",
            font=("Menlo", 11),
            wrap="word",
        )
        self.file_log.pack(fill="both", expand=True, pady=(8, 0))
        self._file_log("Waiting for file selection...")
    def _build_status_tab(self) -> None:
        card = self._card_frame(self.status_tab)

        tk.Label(
            card,
            text="Implemented Cryptographic Components",
            bg=self.card,
            fg=self.accent,
            font=("Arial", 17, "bold"),
        ).pack(anchor="w")

        tk.Label(
            card,
            text="Core protocol is implemented and tested. GUI is an optional bonus demonstration layer.",
            bg=self.card,
            fg=self.muted,
            font=("Arial", 12),
        ).pack(anchor="w", pady=(6, 0))

        grid = tk.Frame(self.status_tab, bg=self.panel)
        grid.pack(fill="both", expand=True, padx=18, pady=12)

        items = [
            ("SHA-256", "Implemented from scratch"),
            ("HMAC-SHA-256", "Handshake authentication"),
            ("HKDF", "Directional key derivation"),
            ("ChaCha20", "Stream encryption core"),
            ("Poly1305", "Authentication tag"),
            ("ChaCha20-Poly1305", "AEAD with AAD"),
            ("X25519", "Ephemeral key exchange"),
            ("Replay Protection", "Strict sequence validation"),
            ("File Transfer", "Chunked AEAD bonus"),
            ("GUI", "Tkinter bonus interface"),
        ]

        for index, (name, detail) in enumerate(items):
            row = index // 2
            col = index % 2

            item = tk.Frame(grid, bg=self.card, padx=14, pady=14)
            item.grid(row=row, column=col, padx=10, pady=10, sticky="nsew")

            tk.Label(
                item,
                text=f"✓ {name}",
                bg=self.card,
                fg=self.green,
                font=("Arial", 13, "bold"),
            ).pack(anchor="w")

            tk.Label(
                item,
                text=detail,
                bg=self.card,
                fg=self.muted,
                font=("Arial", 11),
            ).pack(anchor="w", pady=(4, 0))

        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

    def _log(self, message: str) -> None:
        self.chat_log.configure(state="normal")
        self.chat_log.insert("end", message + "\n")
        self.chat_log.see("end")
        self.chat_log.configure(state="disabled")

    def _file_log(self, message: str) -> None:
        self.file_log.configure(state="normal")
        self.file_log.insert("end", message + "\n")
        self.file_log.see("end")
        self.file_log.configure(state="disabled")                
    def _send_client_message(self) -> None:
        plaintext = self.message_entry.get().encode("utf-8")
        if not plaintext:
            messagebox.showwarning(APP_TITLE, "Please enter a message first.")
            return

        record = self.client.encrypt_message(plaintext)
        received = self.server.decrypt_message(record)
        header_bytes, ciphertext, tag = parse_record(record)
        header = parse_header(header_bytes)

        self._log("")
        self._log(f"CLIENT plaintext: {plaintext.decode('utf-8', errors='replace')}")
        self._log(f"Encrypted record length: {len(record)} bytes")
        self._log(f"Header sequence: {header.sequence_number}")
        self._log(f"Ciphertext preview: {ciphertext[:16].hex()}...")
        self._log(f"Tag: {tag.hex()}")
        self._log(f"SERVER decrypted: {received.plaintext.decode('utf-8', errors='replace')}")

    def _send_server_reply(self) -> None:
        reply = b"Secure reply from server"
        record = self.server.encrypt_message(reply)
        received = self.client.decrypt_message(record)
        header_bytes, ciphertext, tag = parse_record(record)
        header = parse_header(header_bytes)

        self._log("")
        self._log("SERVER plaintext: Secure reply from server")
        self._log(f"Encrypted record length: {len(record)} bytes")
        self._log(f"Header sequence: {header.sequence_number}")
        self._log(f"Ciphertext preview: {ciphertext[:16].hex()}...")
        self._log(f"Tag: {tag.hex()}")
        self._log(f"CLIENT decrypted: {received.plaintext.decode('utf-8', errors='replace')}")

    def _tamper_test(self) -> None:
        demo_client, demo_server = make_demo_channels()
        record = demo_client.encrypt_message(b"tamper detection demo")

        tampered = bytearray(record)
        tampered[-1] ^= 1

        self._log("")
        self._log("Tamper test started: flipping one byte in a fresh encrypted record...")

        try:
            demo_server.decrypt_message(bytes(tampered))
            self._log("ERROR: tampered record was accepted.")
        except ValueError as exc:
            self._log(f"Tamper detected successfully: {exc}")

    def _reset_chat(self) -> None:
        self.client, self.server = make_demo_channels()
        self.chat_log.configure(state="normal")
        self.chat_log.delete("1.0", "end")
        self.chat_log.configure(state="disabled")
        self._log("Demo reset. Sequence numbers and replay state restarted.")        
    def _choose_file(self) -> None:
        selected = filedialog.askopenfilename(title="Choose a file for SecureChannel transfer")
        if not selected:
            return

        self.selected_file = Path(selected)
        self.file_label.configure(text=str(self.selected_file))
        self._file_log(f"Selected file: {self.selected_file}")

    def _run_file_transfer(self) -> None:
        if self.selected_file is None:
            messagebox.showwarning(APP_TITLE, "Please choose a file first.")
            return

        try:
            chunk_size = int(self.chunk_entry.get())
            if chunk_size <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror(APP_TITLE, "Chunk size must be a positive integer.")
            return

        client, server = make_demo_channels()
        output_dir = Path.cwd() / "gui_received"

        try:
            records = file_to_records(client, self.selected_file, chunk_size=chunk_size)
            output_file = records_to_file(server, records, output_dir)
        except Exception as exc:
            messagebox.showerror(APP_TITLE, f"File transfer failed: {exc}")
            return

        header_bytes, _, _ = parse_record(records[0])
        header = parse_header(header_bytes)

        self._file_log("")
        self._file_log(f"Input file: {self.selected_file}")
        self._file_log(f"Output file: {output_file}")
        self._file_log(f"Records/chunks sent: {len(records)}")
        self._file_log(f"First record message_type: {header.message_type}")
        self._file_log(f"Expected file message_type: {MSG_TYPE_FILE_CHUNK}")
        self._file_log("File transfer completed successfully.")


def create_app() -> tk.Tk:
    root = tk.Tk()
    SecureChannelGUI(root)
    return root


def main() -> None:
    root = create_app()
    root.mainloop()        