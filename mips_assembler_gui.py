import re
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

TEXT_BASE = 0x00400000
DATA_BASE = 0x10010000


class AssemblerError(Exception):
    pass


class MIPSAssembler:
    def __init__(self):
        self.registers = self._build_register_map()
        self.opcodes = {
            "addi": 0x08,
            "andi": 0x0C,
            "ori":  0x0D,
            "lw":   0x23,
            "sw":   0x2B,
            "beq":  0x04,
            "bne":  0x05,
            "lui":  0x0F,
            "j":    0x02,
            "jal":  0x03,
        }
        self.functs = {
            "add": 0x20,
            "sub": 0x22,
            "and": 0x24,
            "or":  0x25,
            "slt": 0x2A,
            "jr":  0x08,
        }

    def _build_register_map(self):
        regs = {
            "$zero": 0,
            "$at": 1,
            "$v0": 2, "$v1": 3,
            "$a0": 4, "$a1": 5, "$a2": 6, "$a3": 7,
        }
        for i in range(10):
            regs[f"$t{i}"] = 8 + i
        for i in range(8):
            regs[f"$s{i}"] = 16 + i
        regs["$t8"] = 24
        regs["$t9"] = 25
        regs["$k0"] = 26
        regs["$k1"] = 27
        regs["$gp"] = 28
        regs["$sp"] = 29
        regs["$fp"] = 30
        regs["$ra"] = 31
        for i in range(32):
            regs[f"${i}"] = i
        return regs

    # ---------- public API ----------

    def assemble_program(self, source: str):
        lines = source.splitlines()
        symbols, text_records = self._first_pass(lines)
        words = self._second_pass(text_records, symbols)

        listing_lines = []
        for (lineno, addr, src_line), word in zip(text_records, words):
            hex_val = f"{word:08X}"
            bin_val = f"{word:032b}"
            listing_lines.append(
                f"{addr:08X}: {hex_val}  {bin_val}    ; line {lineno}: {src_line.strip()}"
            )
        return words, "\n".join(listing_lines)

    def assemble_single_instruction(self, line: str):
        cleaned = self._strip_comment(line).strip()
        if not cleaned:
            raise AssemblerError("Empty instruction.")
        return self._encode_instruction(cleaned, TEXT_BASE, {})

    # ---------- passes ----------

    def _strip_comment(self, line: str) -> str:
        line = re.split(r"#|;", line, maxsplit=1)[0]
        line = re.split(r"//", line, maxsplit=1)[0]
        return line

    def _first_pass(self, lines):
        symbols = {}
        text_records = []
        current_segment = None
        pc = TEXT_BASE
        data_ptr = DATA_BASE

        for lineno, raw_line in enumerate(lines, start=1):
            line = self._strip_comment(raw_line).strip()
            if not line:
                continue

            if line.startswith(".text"):
                current_segment = "text"
                continue
            if line.startswith(".data"):
                current_segment = "data"
                continue

            while True:
                colon_idx = line.find(":")
                if colon_idx == -1:
                    break
                label = line[:colon_idx].strip()
                if not label:
                    raise AssemblerError(f"Line {lineno}: Empty label.")
                if label in symbols:
                    raise AssemblerError(f"Line {lineno}: Duplicate label '{label}'.")
                if current_segment == "text":
                    symbols[label] = pc
                elif current_segment == "data":
                    symbols[label] = data_ptr
                else:
                    current_segment = "text"
                    symbols[label] = pc
                line = line[colon_idx + 1 :].strip()
                if not line:
                    break

            if not line:
                continue

            if line.startswith("."):
                directive_parts = re.split(r"\s+", line)
                directive = directive_parts[0].lower()
                if current_segment == "data" and directive == ".word":
                    if len(directive_parts) < 2:
                        raise AssemblerError(
                            f"Line {lineno}: .word directive requires values."
                        )
                    rest = line[len(directive) :].strip()
                    values = [v.strip() for v in rest.split(",") if v.strip()]
                    data_ptr += 4 * len(values)
                continue

            if current_segment != "text":
                if current_segment is None:
                    current_segment = "text"
                else:
                    raise AssemblerError(
                        f"Line {lineno}: Instruction found outside .text segment."
                    )

            text_records.append((lineno, pc, raw_line))
            pc += 4

        return symbols, text_records

    def _second_pass(self, text_records, symbols):
        words = []
        for lineno, addr, raw_line in text_records:
            line = self._strip_comment(raw_line).strip()
            if not line:
                continue
            colon_idx = line.rfind(":")
            if colon_idx != -1:
                line = line[colon_idx + 1 :].strip()
                if not line:
                    continue
            try:
                word = self._encode_instruction(line, addr, symbols)
            except AssemblerError as e:
                raise AssemblerError(f"Line {lineno}: {e}")
            words.append(word)
        return words

    # ---------- encoding helpers ----------

    def _parse_register(self, token: str) -> int:
        token = token.strip()
        if token not in self.registers:
            raise AssemblerError(f"Unknown register '{token}'.")
        return self.registers[token]

    def _parse_immediate(self, token: str) -> int:
        token = token.strip()
        try:
            return int(token, 0)
        except ValueError:
            raise AssemblerError(f"Invalid immediate value '{token}'.")

    def _split_tokens(self, line: str):
        parts = re.split(r"[,\s]+", line.strip())
        return [p for p in parts if p]

    def _encode_instruction(self, line: str, pc: int, symbols: dict) -> int:
        tokens = self._split_tokens(line)
        if not tokens:
            raise AssemblerError("Empty instruction.")
        mnemonic = tokens[0].lower()
        args = tokens[1:]

        # R-type
        if mnemonic in ("add", "sub", "and", "or", "slt"):
            if len(args) != 3:
                raise AssemblerError(f"{mnemonic} expects rd, rs, rt.")
            rd = self._parse_register(args[0])
            rs = self._parse_register(args[1])
            rt = self._parse_register(args[2])
            funct = self.functs[mnemonic]
            opcode = 0
            shamt = 0
            return (
                (opcode << 26)
                | (rs << 21)
                | (rt << 16)
                | (rd << 11)
                | (shamt << 6)
                | funct
            )

        if mnemonic == "jr":
            if len(args) != 1:
                raise AssemblerError("jr expects rs.")
            rs = self._parse_register(args[0])
            rt = rd = shamt = 0
            funct = self.functs["jr"]
            opcode = 0
            return (
                (opcode << 26)
                | (rs << 21)
                | (rt << 16)
                | (rd << 11)
                | (shamt << 6)
                | funct
            )

        # I-type arithmetic / logic
        if mnemonic in ("addi", "andi", "ori", "lui"):
            if mnemonic == "lui":
                if len(args) != 2:
                    raise AssemblerError("lui expects rt, imm.")
                rt = self._parse_register(args[0])
                rs = 0
                imm = self._parse_immediate(args[1])
            else:
                if len(args) != 3:
                    raise AssemblerError(f"{mnemonic} expects rt, rs, imm.")
                rt = self._parse_register(args[0])
                rs = self._parse_register(args[1])
                imm = self._parse_immediate(args[2])
            opcode = self.opcodes[mnemonic]
            imm &= 0xFFFF
            return (opcode << 26) | (rs << 21) | (rt << 16) | imm

        # load / store
        if mnemonic in ("lw", "sw"):
            if len(args) != 2:
                raise AssemblerError(f"{mnemonic} expects rt, offset(base).")
            rt = self._parse_register(args[0])
            m = re.match(
                r"^\s*([-+]?(?:0x[0-9a-fA-F]+|\d+))\((\$[a-zA-Z0-9]+)\)\s*$", args[1]
            )
            if not m:
                raise AssemblerError(
                    f"Invalid memory operand '{args[1]}', expected offset(base)."
                )
            imm_str, base_reg = m.groups()
            rs = self._parse_register(base_reg)
            imm = self._parse_immediate(imm_str)
            opcode = self.opcodes[mnemonic]
            imm &= 0xFFFF
            return (opcode << 26) | (rs << 21) | (rt << 16) | imm

        # branches
        if mnemonic in ("beq", "bne"):
            if len(args) != 3:
                raise AssemblerError(f"{mnemonic} expects rs, rt, label.")
            rs = self._parse_register(args[0])
            rt = self._parse_register(args[1])
            label = args[2]
            if label not in symbols:
                raise AssemblerError(f"Undefined label '{label}'.")
            target_addr = symbols[label]
            offset = (target_addr - (pc + 4)) // 4
            if offset < -32768 or offset > 32767:
                raise AssemblerError(
                    f"Branch target '{label}' out of range for 16-bit offset."
                )
            imm = offset & 0xFFFF
            opcode = self.opcodes[mnemonic]
            return (opcode << 26) | (rs << 21) | (rt << 16) | imm

        # jumps
        if mnemonic in ("j", "jal"):
            if len(args) != 1:
                raise AssemblerError(f"{mnemonic} expects label.")
            label = args[0]
            if label not in symbols:
                raise AssemblerError(f"Undefined label '{label}'.")
            target_addr = symbols[label]
            target = (target_addr >> 2) & 0x3FFFFFF
            opcode = self.opcodes[mnemonic]
            return (opcode << 26) | target

        raise AssemblerError(f"Unknown or unsupported instruction '{mnemonic}'.")


# ---------- GUI with dark theme C ----------

class AssemblerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("MIPS Assembler")
        self.assembler = MIPSAssembler()
        self.last_words = []

        self._build_widgets()

    # styling helpers
    def _style_button(self, btn):
        btn.configure(
            bg="#233044",
            fg="#E5E7EB",
            activebackground="#31405A",
            activeforeground="#F9FAFB",
            relief="flat",
            bd=0,
            padx=12,
            pady=6,
            cursor="hand2",
            font=("Segoe UI", 12, "bold"),
        )

    def _style_entry(self, widget):
        widget.configure(
            bg="#0E1824",
            fg="#E5E7EB",
            insertbackground="#E5E7EB",
            relief="flat",
            highlightthickness=2,
            highlightbackground="#233044",
            highlightcolor="#3B82F6",
        )

    def _style_text(self, widget):
        widget.configure(
            bg="#0E1824",
            fg="#E5E7EB",
            insertbackground="#E5E7EB",
            relief="flat",
            highlightthickness=2,
            highlightbackground="#233044",
            highlightcolor="#3B82F6",
        )

    def _card(self, parent):
        # outer frame as "shadow"
        outer = tk.Frame(parent, bg="#0E1824")
        outer.pack(fill=tk.BOTH, expand=True)
        # inner frame looks like rounded card (thick border + padding)
        inner = tk.Frame(
            outer,
            bg="#14202E",
            highlightbackground="#233044",
            highlightthickness=3,   # thicker border
            bd=0,
        )
        inner.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        return inner

    def _build_widgets(self):
        self.root.configure(bg="#0E1824")
        base_font = ("Segoe UI", 13)
        mono_font = ("Consolas", 13)

        # Title
        title = tk.Label(
            self.root,
            text="MIPS Assembler",
            fg="#E5E7EB",
            bg="#0E1824",
            font=("Segoe UI", 18, "bold"),
        )
        title.pack(anchor="w", padx=20, pady=(16, 0))

        subtitle = tk.Label(
            self.root,
            text="Convert MIPS instructions and programs into 32-bit binary / hex",
            fg="#9CA3AF",
            bg="#0E1824",
            font=("Segoe UI", 12),
        )
        subtitle.pack(anchor="w", padx=20, pady=(4, 14))

        # ---------- INPUT CARD ----------
        input_container = tk.Frame(self.root, bg="#0E1824")
        input_container.pack(fill=tk.BOTH, expand=False, padx=18, pady=(0, 10))

        input_card = self._card(input_container)

        input_label = tk.Label(
            input_card,
            text="Input",
            fg="#E5E7EB",
            bg="#14202E",
            font=("Segoe UI", 15, "bold"),
        )
        input_label.pack(anchor="w", padx=14, pady=(10, 4))

        # single instruction row
        single_row = tk.Frame(input_card, bg="#14202E")
        single_row.pack(fill=tk.X, padx=14, pady=(4, 8))

        caption = tk.Label(
            single_row,
            text="Single MIPS instruction:",
            fg="#9CA3AF",
            bg="#14202E",
            font=base_font,
        )
        caption.pack(side=tk.LEFT)

        self.single_entry = tk.Entry(single_row, font=mono_font, width=40)
        self._style_entry(self.single_entry)
        self.single_entry.pack(side=tk.LEFT, padx=(8, 8))

        self.single_btn = tk.Button(single_row, text="Assemble", command=self.assemble_single)
        self._style_button(self.single_btn)
        self.single_btn.pack(side=tk.LEFT)

        self.single_result = tk.Label(
            input_card,
            text="Hex: –    Binary: –",
            fg="#E5E7EB",
            bg="#14202E",
            font=("Consolas", 12),
            anchor="w",
            justify="left",
        )
        self.single_result.pack(fill=tk.X, padx=14, pady=(0, 10))

        # program source
        prog_caption = tk.Label(
            input_card,
            text="Program (.text / .data):",
            fg="#9CA3AF",
            bg="#14202E",
            font=base_font,
        )
        prog_caption.pack(anchor="w", padx=14)

        self.source_text = scrolledtext.ScrolledText(
            input_card, height=8, font=mono_font, wrap="none"
        )
        self._style_text(self.source_text)
        self.source_text.pack(fill=tk.BOTH, expand=True, padx=14, pady=(4, 10))

        # buttons row
        btn_row = tk.Frame(input_card, bg="#14202E")
        btn_row.pack(anchor="e", padx=14, pady=(0, 12))

        self.assemble_btn = tk.Button(
            btn_row, text="Assemble program", command=self.assemble_program
        )
        self._style_button(self.assemble_btn)
        self.assemble_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.save_hex_btn = tk.Button(
            btn_row, text="Export HEX", command=self.save_hex
        )
        self._style_button(self.save_hex_btn)
        self.save_hex_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.save_bin_btn = tk.Button(
            btn_row, text="Export BIN", command=self.save_binary
        )
        self._style_button(self.save_bin_btn)
        self.save_bin_btn.pack(side=tk.LEFT)

        # ---------- OUTPUT CARD ----------
        output_container = tk.Frame(self.root, bg="#0E1824")
        output_container.pack(fill=tk.BOTH, expand=True, padx=18, pady=(0, 18))

        output_card = self._card(output_container)

        output_label = tk.Label(
            output_card,
            text="Output",
            fg="#E5E7EB",
            bg="#14202E",
            font=("Segoe UI", 15, "bold"),
        )
        output_label.pack(anchor="w", padx=14, pady=(10, 6))

        main_out = tk.Frame(output_card, bg="#14202E")
        main_out.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 12))

        # listing area
        listing_box = tk.Frame(
            main_out,
            bg="#14202E",
            highlightbackground="#233044",
            highlightthickness=2,
        )
        listing_box.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 6))

        listing_label = tk.Label(
            listing_box,
            text="Listing",
            fg="#9CA3AF",
            bg="#14202E",
            font=base_font,
            anchor="w",
        )
        listing_label.pack(anchor="w", padx=10, pady=(6, 0))

        self.output_text = scrolledtext.ScrolledText(
            listing_box, height=12, font=mono_font, wrap="none"
        )
        self._style_text(self.output_text)
        self.output_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=(4, 8))

        # encoded hex + binary
        bits_box = tk.Frame(
            main_out,
            bg="#14202E",
            highlightbackground="#233044",
            highlightthickness=2,
        )
        bits_box.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(6, 0))

        bits_label = tk.Label(
            bits_box,
            text="Encoded words",
            fg="#9CA3AF",
            bg="#14202E",
            font=base_font,
            anchor="w",
        )
        bits_label.pack(anchor="w", padx=10, pady=(6, 0))

        cols = tk.Frame(bits_box, bg="#14202E")
        cols.pack(fill=tk.BOTH, expand=True, padx=6, pady=(4, 8))

        # hex column
        hex_col = tk.Frame(cols, bg="#14202E")
        hex_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 3))

        hex_label = tk.Label(
            hex_col,
            text="Hex",
            fg="#E5E7EB",
            bg="#14202E",
            font=base_font,
        )
        hex_label.pack(anchor="w", padx=6, pady=(0, 2))

        self.hex_text = scrolledtext.ScrolledText(
            hex_col, height=12, font=mono_font, wrap="none"
        )
        self._style_text(self.hex_text)
        self.hex_text.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 4))

        # binary column
        bin_col = tk.Frame(cols, bg="#14202E")
        bin_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(3, 4))

        bin_label = tk.Label(
            bin_col,
            text="Binary",
            fg="#E5E7EB",
            bg="#14202E",
            font=base_font,
        )
        bin_label.pack(anchor="w", padx=6, pady=(0, 2))

        self.bin_text = scrolledtext.ScrolledText(
            bin_col, height=12, font=mono_font, wrap="none"
        )
        self._style_text(self.bin_text)
        self.bin_text.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 4))

    # ---------- callbacks ----------

    def assemble_single(self):
        line = self.single_entry.get()
        try:
            word = self.assembler.assemble_single_instruction(line)
            bin_str = f"{word:032b}"
            hex_str = f"{word:08X}"
            self.single_result.config(
                text=f"Hex: 0x{hex_str}   Binary: {bin_str}"
            )
        except AssemblerError as e:
            messagebox.showerror("Assembler Error", str(e))

    def assemble_program(self):
        source = self.source_text.get("1.0", tk.END)
        try:
            words, listing = self.assembler.assemble_program(source)
        except AssemblerError as e:
            messagebox.showerror("Assembler Error", str(e))
            return

        self.last_words = words

        self.output_text.delete("1.0", tk.END)
        self.output_text.insert(tk.END, listing)

        hex_lines = "\n".join(f"{w:08X}" for w in words)
        bin_lines = "\n".join(f"{w:032b}" for w in words)

        self.hex_text.delete("1.0", tk.END)
        self.hex_text.insert(tk.END, hex_lines)

        self.bin_text.delete("1.0", tk.END)
        self.bin_text.insert(tk.END, bin_lines)

    def save_binary(self):
        if not self.last_words:
            messagebox.showinfo("No data", "Please assemble a program first.")
            return
        filename = filedialog.asksaveasfilename(
            defaultextension=".bin.txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Save Binary Output",
        )
        if not filename:
            return
        try:
            with open(filename, "w") as f:
                for w in self.last_words:
                    f.write(f"{w:032b}\n")
            messagebox.showinfo("Saved", f"Binary output saved to:\n{filename}")
        except OSError as e:
            messagebox.showerror("File Error", str(e))

    def save_hex(self):
        if not self.last_words:
            messagebox.showinfo("No data", "Please assemble a program first.")
            return
        filename = filedialog.asksaveasfilename(
            defaultextension=".hex.txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Save Hex Output",
        )
        if not filename:
            return
        try:
            with open(filename, "w") as f:
                for w in self.last_words:
                    f.write(f"{w:08X}\n")
            messagebox.showinfo("Saved", f"Hex output saved to:\n{filename}")
        except OSError as e:
            messagebox.showerror("File Error", str(e))


if __name__ == "__main__":
    root = tk.Tk()
    app = AssemblerGUI(root)
    root.mainloop()
