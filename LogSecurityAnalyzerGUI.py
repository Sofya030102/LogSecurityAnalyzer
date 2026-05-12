import os
import re
import csv
import gzip
import zipfile
import json
import time
import threading
from collections import Counter
from datetime import datetime
import io

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext



# бэкенд логика обработки из консольной версии

def load_config(config_path, log_callback):
    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        log_callback(f"[ОШИБКА] Ошибка загрузки конфига {config_path}: {e}")
        return {}


def load_whitelist(whitelist_path, log_callback):
    whitelist = set()
    try:
        with open(whitelist_path, 'r', encoding='utf-8') as f:
            for line in f:
                item = line.strip()
                if item and not item.startswith('#'):
                    whitelist.add(item)
    except FileNotFoundError:
        log_callback(f"[ВНИМАНИЕ] Файл белого списка {whitelist_path} не найден. Фильтрация отключена.")
    return whitelist


def generate_lines_from_file(file_path, log_callback):
    ext = os.path.splitext(file_path)[1].lower()
    try:
        if ext == '.gz':
            with gzip.open(file_path, 'rt', encoding='utf-8', errors='ignore') as f:
                for line in f: yield line
        elif ext == '.zip':
            with zipfile.ZipFile(file_path, 'r') as z:
                for filename in z.namelist():
                    with z.open(filename) as f:
                        text_f = io.TextIOWrapper(f, encoding='utf-8', errors='ignore')
                        for line in text_f: yield line
        elif ext == '.evtx':
            log_callback(f"[ПРОПУСК] {file_path}: поддержка .evtx требует конвертации.")
            return
        else:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f: yield line
    except Exception as e:
        log_callback(f"[ОШИБКА] при чтении файла {file_path}: {e}")


class IoCExtractor:
    def __init__(self, config, whitelist):
        self.whitelist = whitelist
        self.patterns = {
            name: re.compile(pattern)
            for name, pattern in config.get('regex_patterns', {}).items()
        }
        self.ts_pattern = re.compile(r'^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}')

    def process_line(self, line):
        events, found_ips = [], []
        line_stripped = line.strip()
        if not line_stripped:
            return events, found_ips

        ts_match = self.ts_pattern.search(line_stripped)
        timestamp = ts_match.group(0) if ts_match else datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for ioc_type, regex in self.patterns.items():
            matches = regex.findall(line_stripped)
            for match in matches:
                if isinstance(match, tuple): match = match[0]
                if match in self.whitelist: continue

                event = {
                    "Timestamp": timestamp,
                    "Source_IP": match if "ipv4" in ioc_type or "ipv6" in ioc_type else "N/A",
                    "Event_Type": f"Found_{ioc_type}",
                    "Raw_Log_Line": line_stripped[:200]
                }
                events.append(event)
                if "ipv" in ioc_type: found_ips.append(match)

        return events, found_ips



# графический интерфейс GUI

class LogAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("LogSecurityAnalyzer v1.0")
        self.root.geometry("800x650")
        self.root.resizable(False, False)

        # переменные путей
        self.input_var = tk.StringVar(value="logs/")
        self.config_var = tk.StringVar(value="config.json")
        self.whitelist_var = tk.StringVar(value="whitelist.txt")
        self.output_var = tk.StringVar(value="report.csv")

        self.setup_ui()

    def setup_ui(self):
        # фрейм для настроек путей
        settings_frame = tk.LabelFrame(self.root, text="Настройки путей", padx=10, pady=10)
        settings_frame.pack(fill="x", padx=10, pady=10)

        self._create_path_row(settings_frame, "Логи (Файл/Папка):", self.input_var, 0, browse_folder=True,
                              browse_file=True)
        self._create_path_row(settings_frame, "Файл конфигурации:", self.config_var, 1, browse_file=True)
        self._create_path_row(settings_frame, "Белый список (Whitelist):", self.whitelist_var, 2, browse_file=True)
        self._create_path_row(settings_frame, "Файл отчета (CSV):", self.output_var, 3, browse_save=True)

        # кнопка запуска
        self.start_btn = tk.Button(self.root, text="ЗАПУСТИТЬ АНАЛИЗ", font=("Arial", 12, "bold"),
                                   bg="#4CAF50", fg="white", command=self.start_analysis_thread)
        self.start_btn.pack(fill="x", padx=10, pady=5)

        # фрейм для вывода консоли
        console_frame = tk.LabelFrame(self.root, text="Консоль вывода", padx=10, pady=10)
        console_frame.pack(fill="both", expand=True, padx=10, pady=10)

        self.console_text = scrolledtext.ScrolledText(console_frame, wrap=tk.WORD, state='disabled',
                                                      font=("Consolas", 10))
        self.console_text.pack(fill="both", expand=True)

    def _create_path_row(self, parent, label_text, string_var, row, browse_folder=False, browse_file=False,
                         browse_save=False):
        tk.Label(parent, text=label_text, width=20, anchor="e").grid(row=row, column=0, padx=5, pady=5)
        tk.Entry(parent, textvariable=string_var, width=50).grid(row=row, column=1, padx=5, pady=5)

        btn_frame = tk.Frame(parent)
        btn_frame.grid(row=row, column=2, padx=5, pady=5)

        if browse_folder:
            tk.Button(btn_frame, text="Папка", command=lambda: self.browse(string_var, 'folder')).pack(side="left",
                                                                                                       padx=2)
        if browse_file:
            tk.Button(btn_frame, text="Файл", command=lambda: self.browse(string_var, 'file')).pack(side="left", padx=2)
        if browse_save:
            tk.Button(btn_frame, text="Сохранить как", command=lambda: self.browse(string_var, 'save')).pack(
                side="left", padx=2)

    def browse(self, string_var, dialog_type):
        path = ""
        if dialog_type == 'folder':
            path = filedialog.askdirectory()
        elif dialog_type == 'file':
            path = filedialog.askopenfilename()
        elif dialog_type == 'save':
            path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")])

        if path:
            string_var.set(path)

    def log_to_console(self, msg):
        """Потокобезопасный вывод текста в консоль GUI"""
        self.console_text.configure(state='normal')
        self.console_text.insert(tk.END, msg + "\n")
        self.console_text.see(tk.END)
        self.console_text.configure(state='disabled')

    def start_analysis_thread(self):
        self.start_btn.config(state="disabled", text="ИДЕТ ОБРАБОТКА...")
        self.console_text.configure(state='normal')
        self.console_text.delete(1.0, tk.END)
        self.console_text.configure(state='disabled')

        # запуск в отдельном потоке, чтобы GUI не зависал
        threading.Thread(target=self.run_analysis, daemon=True).start()

    def run_analysis(self):
        try:
            self.log_to_console("=" * 60)
            self.log_to_console(" ЗАПУСК АНАЛИЗАТОРА ЛОГОВ")
            self.log_to_console("=" * 60)

            input_path = self.input_var.get()
            config_path = self.config_var.get()
            whitelist_path = self.whitelist_var.get()
            output_path = self.output_var.get()

            config = load_config(config_path, self.log_to_console)
            if not config:
                self.log_to_console("[ОСТАНОВКА] Не удалось загрузить конфигурацию.")
                return

            whitelist = load_whitelist(whitelist_path, self.log_to_console)
            extractor = IoCExtractor(config, whitelist)

            ip_counter = Counter()
            time_counter = Counter()
            total_lines = 0
            total_events = 0
            start_time = time.time()

            # сбор файлов для анализа
            files_to_process = []
            if os.path.isdir(input_path):
                for root, _, files in os.walk(input_path):
                    for file in files:
                        if file.endswith(('.log', '.txt', '.csv', '.gz', '.zip')):
                            files_to_process.append(os.path.join(root, file))
            elif os.path.exists(input_path):
                files_to_process.append(input_path)
            else:
                self.log_to_console(f"[ОШИБКА] Путь {input_path} не найден.")
                return

            with open(output_path, 'w', newline='', encoding='utf-8') as csv_file:
                fieldnames = ['Timestamp', 'Source_IP', 'Event_Type', 'Raw_Log_Line']
                writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
                writer.writeheader()

                for file_path in files_to_process:
                    self.log_to_console(f"[*] Обработка файла: {os.path.basename(file_path)}")

                    for line in generate_lines_from_file(file_path, self.log_to_console):
                        total_lines += 1
                        events, ips = extractor.process_line(line)

                        if events:
                            writer.writerows(events)
                            total_events += len(events)
                            for event in events:
                                minute_bucket = event["Timestamp"].rsplit(':', 1)[0]
                                time_counter[minute_bucket] += 1
                        if ips:
                            ip_counter.update(ips)

            # формирование отчета
            elapsed_time = time.time() - start_time
            speed = total_lines / elapsed_time if elapsed_time > 0 else 0

            self.log_to_console("\n" + "=" * 60)
            self.log_to_console(" СВОДНЫЙ ОТЧЕТ ОБ ИНЦИДЕНТАХ")
            self.log_to_console("=" * 60)
            self.log_to_console(f"Обработано строк: {total_lines:,}")
            self.log_to_console(f"Найдено инцидентов: {total_events:,}")
            self.log_to_console(f"Время работы: {elapsed_time:.2f} сек (Скорость: {speed:,.0f} строк/сек)")

            self.log_to_console("-" * 60)
            self.log_to_console("ТОП-5 АТАКУЮЩИХ IP-АДРЕСОВ:")
            for ip, count in ip_counter.most_common(5):
                self.log_to_console(f"  [+] {ip}: {count} событий")

            self.log_to_console("-" * 60)
            self.log_to_console("ПИКИ АКТИВНОСТИ (Топ-5 минут):")
            for time_bucket, count in time_counter.most_common(5):
                self.log_to_console(f"  [!] {time_bucket}: {count} событий")

            self.log_to_console("=" * 60)
            self.log_to_console(f"[ОК] Отчет успешно сохранен в: {output_path}")

        except Exception as e:
            self.log_to_console(f"\n[КРИТИЧЕСКАЯ ОШИБКА] {e}")
        finally:
            # возвращаем кнопку в исходное состояние
            self.start_btn.config(state="normal", text="ЗАПУСТИТЬ АНАЛИЗ")


# запуск приложения
if __name__ == "__main__":
    root = tk.Tk()
    app = LogAnalyzerApp(root)
    root.mainloop()