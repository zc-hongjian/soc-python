"""Tkinter 桌面版 Web 日志分析器（中文界面）。"""

from __future__ import annotations

import csv
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, font as tkfont, messagebox, ttk

from log_analyzer import analyze_log, format_text, write_markdown_report


BG = "#f4f6f8"
CARD = "#ffffff"
ACCENT = "#0f766e"
ACCENT_DARK = "#115e59"
ACCENT_LIGHT = "#ccfbf1"
TEXT = "#1f2937"
MUTED = "#6b7280"
BORDER = "#e5e7eb"
FONT = "Microsoft YaHei UI"


class SocLogAnalyzerApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("SOC Web 日志分析器")
        self.root.geometry("1040x700")
        self.root.minsize(820, 560)
        self.root.configure(bg=BG)
        self.root.option_add("*tearOff", False)

        self.file_path = tk.StringVar()
        self.status_var = tk.StringVar(value="就绪")
        self.last_result = None
        self.last_top_n = 50

        self._configure_style()
        self._build_ui()

    def _configure_style(self) -> None:
        default_font = tkfont.nametofont("TkDefaultFont")
        default_font.configure(family=FONT, size=10)

        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", font=(FONT, 10), background=BG)
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Card.TLabel", background=CARD, foreground=TEXT)
        style.configure(
            "Title.TLabel",
            font=(FONT, 16, "bold"),
            background=BG,
            foreground=ACCENT,
        )
        style.configure(
            "Subtitle.TLabel",
            font=(FONT, 9),
            background=BG,
            foreground=MUTED,
        )
        style.configure("Status.TLabel", background=BG, foreground=MUTED)

        style.configure(
            "TButton",
            padding=(12, 7),
            font=(FONT, 10),
            background=ACCENT,
            foreground="#ffffff",
            borderwidth=0,
            focusthickness=0,
        )
        style.map(
            "TButton",
            background=[("active", "#0d9488"), ("pressed", ACCENT_DARK)],
            foreground=[("disabled", "#d1d5db")],
        )
        style.configure(
            "Secondary.TButton",
            background="#eef2f7",
            foreground=TEXT,
        )
        style.map(
            "Secondary.TButton",
            background=[("active", "#e5e7eb"), ("pressed", "#d1d5db")],
            foreground=[("disabled", "#9ca3af")],
        )

        style.configure(
            "TEntry",
            padding=8,
            fieldbackground=CARD,
            foreground=TEXT,
            bordercolor=BORDER,
            lightcolor=BORDER,
            darkcolor=BORDER,
        )

        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            padding=(14, 8),
            font=(FONT, 10),
            background="#e8edf3",
            foreground=TEXT,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", ACCENT_LIGHT)],
            foreground=[("selected", ACCENT)],
        )

        style.configure(
            "Treeview",
            background=CARD,
            fieldbackground=CARD,
            foreground=TEXT,
            rowheight=28,
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            font=(FONT, 9, "bold"),
            background="#eef2f7",
            foreground=TEXT,
            padding=(8, 5),
        )
        style.map(
            "Treeview",
            background=[("selected", ACCENT_LIGHT)],
            foreground=[("selected", ACCENT_DARK)],
        )

    def _build_ui(self) -> None:
        header = ttk.Frame(self.root, padding=(18, 16, 18, 4))
        header.pack(fill="x")
        ttk.Label(
            header, text="SOC Web 日志分析器", style="Title.TLabel"
        ).pack(anchor="w")
        ttk.Label(
            header,
            text="选择访问日志，快速查看高频 IP、URL、状态码与请求方法",
            style="Subtitle.TLabel",
        ).pack(anchor="w", pady=(4, 0))

        control = ttk.Frame(self.root, padding=(12, 12), style="Card.TFrame")
        control.pack(fill="x", padx=18, pady=(10, 6))
        control.columnconfigure(1, weight=1)

        ttk.Label(
            control, text="日志文件：", style="Card.TLabel"
        ).grid(row=0, column=0, sticky="w")

        self.path_entry = ttk.Entry(control, textvariable=self.file_path)
        self.path_entry.grid(row=0, column=1, sticky="ew", padx=(10, 10))

        ttk.Button(
            control, text="浏览…", command=self.browse
        ).grid(row=0, column=2)
        ttk.Button(
            control, text="开始分析", command=self.analyze
        ).grid(row=0, column=3, padx=(10, 0))

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=18, pady=(4, 6))

        self.summary_text = self._build_text_tab("概览")
        self.ip_tree = self._build_table_tab(
            "高频 IP", ("来源 IP", "访问次数"), (320, 120)
        )
        self.url_tree = self._build_table_tab(
            "高频 URL", ("URL", "访问次数"), (620, 120)
        )
        self.status_tree = self._build_table_tab(
            "状态码", ("状态码", "数量"), (240, 120)
        )
        self.method_tree = self._build_table_tab(
            "请求方法", ("请求方法", "数量"), (240, 120)
        )

        toolbar = ttk.Frame(self.root, padding=(18, 6))
        toolbar.pack(fill="x")
        ttk.Button(
            toolbar,
            text="导出 Markdown",
            style="Secondary.TButton",
            command=self.export_markdown,
        ).pack(side="left")
        ttk.Button(
            toolbar,
            text="导出 CSV",
            style="Secondary.TButton",
            command=self.export_csv,
        ).pack(side="left", padx=(8, 0))
        ttk.Label(
            toolbar,
            textvariable=self.status_var,
            style="Status.TLabel",
        ).pack(side="right")

    def _build_text_tab(self, title: str) -> tk.Text:
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text=title)

        text = tk.Text(
            frame,
            wrap="none",
            undo=True,
            bg=CARD,
            fg=TEXT,
            insertbackground=ACCENT,
            font=(FONT, 10),
            padx=10,
            pady=10,
            relief="flat",
            borderwidth=0,
        )
        text.pack(side="left", fill="both", expand=True)

        scroll_y = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        scroll_y.pack(side="right", fill="y")
        text.configure(yscrollcommand=scroll_y.set)

        scroll_x = ttk.Scrollbar(frame, orient="horizontal", command=text.xview)
        scroll_x.pack(side="bottom", fill="x")
        text.configure(xscrollcommand=scroll_x.set)
        return text

    def _build_table_tab(
        self, title: str, columns: tuple[str, str], widths: tuple[int, int]
    ) -> ttk.Treeview:
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text=title)

        tree = ttk.Treeview(frame, columns=columns, show="headings")
        for column, width in zip(columns, widths):
            tree.heading(column, text=column)
            tree.column(column, width=width, anchor="w")

        scroll_y = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll_y.set)

        tree.pack(side="left", fill="both", expand=True)
        scroll_y.pack(side="right", fill="y")
        return tree

    def browse(self) -> None:
        selected = filedialog.askopenfilename(
            title="选择访问日志",
            filetypes=[
                ("日志文件", "*.log *.txt"),
                ("所有文件", "*.*"),
            ],
        )
        if selected:
            self.file_path.set(selected)

    def analyze(self) -> None:
        raw_path = self.file_path.get().strip()
        if not raw_path:
            messagebox.showwarning("未选择文件", "请先选择日志文件。")
            return

        log_path = Path(raw_path)
        if not log_path.is_file():
            messagebox.showerror(
                "文件不存在", f"文件不存在：\n{log_path}"
            )
            return

        try:
            with log_path.open("r", encoding="utf-8", errors="replace") as lines:
                result = analyze_log(lines)
        except OSError as exc:
            self.status_var.set("读取失败")
            messagebox.showerror("读取失败", f"无法读取日志文件：\n{exc}")
            return

        self.last_result = result
        self.summary_text.delete("1.0", "end")
        self.summary_text.insert("1.0", format_text(result, self.last_top_n))

        self._fill_tree(self.ip_tree, result.ips.most_common(self.last_top_n))
        self._fill_tree(self.url_tree, result.urls.most_common(self.last_top_n))
        self._fill_tree(self.status_tree, result.statuses.most_common())
        self._fill_tree(self.method_tree, result.methods.most_common())

        self.status_var.set(f"已解析 {result.total} 行日志")
        messagebox.showinfo(
            "分析完成", f"已解析 {result.total} 行日志。"
        )

    @staticmethod
    def _fill_tree(tree: ttk.Treeview, rows: list[tuple[str, int]]) -> None:
        tree.delete(*tree.get_children())
        for left, right in rows:
            tree.insert("", "end", values=(left, right))

    def export_markdown(self) -> None:
        if self.last_result is None:
            messagebox.showwarning("无可导出内容", "请先执行分析。")
            return

        output = filedialog.asksaveasfilename(
            title="导出 Markdown 报告",
            defaultextension=".md",
            filetypes=[("Markdown", "*.md"), ("所有文件", "*.*")],
        )
        if not output:
            return

        try:
            write_markdown_report(
                self.last_result, self.last_top_n, Path(output)
            )
        except OSError as exc:
            messagebox.showerror("导出失败", f"无法写入报告：\n{exc}")
            return

        self.status_var.set(f"报告已导出：{output}")
        messagebox.showinfo("导出完成", f"报告已保存：\n{output}")

    def export_csv(self) -> None:
        if self.last_result is None:
            messagebox.showwarning("无可导出内容", "请先执行分析。")
            return

        output = filedialog.asksaveasfilename(
            title="导出 CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("所有文件", "*.*")],
        )
        if not output:
            return

        try:
            with Path(output).open("w", encoding="utf-8-sig", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(["指标", "值", "数量"])
                for metric, rows in (
                    ("IP", self.last_result.ips.most_common(self.last_top_n)),
                    ("URL", self.last_result.urls.most_common(self.last_top_n)),
                    ("状态码", self.last_result.statuses.most_common()),
                    ("请求方法", self.last_result.methods.most_common()),
                ):
                    for value, count in rows:
                        writer.writerow([metric, value, count])
        except OSError as exc:
            messagebox.showerror("导出失败", f"无法写入 CSV：\n{exc}")
            return

        self.status_var.set(f"CSV 已导出：{output}")
        messagebox.showinfo("导出完成", f"CSV 已保存：\n{output}")


def main() -> None:
    root = tk.Tk()
    SocLogAnalyzerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
