import argparse
import os
import re
import csv
import gzip
import zipfile
import json
import logging
import time
from collections import Counter
from datetime import datetime
import io

# настройка логирования
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)



# Загрузка конфигурации и белых списков

def load_config(config_path):
    """загружает правила поиска IoC из файла конфигурации"""
    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"Ошибка загрузки конфига {config_path}: {e}")
        return {}


def load_whitelist(whitelist_path):
    """загружает белый список айпи адресов и доменов построчно"""
    whitelist = set()
    try:
        with open(whitelist_path, 'r', encoding='utf-8') as f:
            for line in f:
                item = line.strip()
                if item and not item.startswith('#'):
                    whitelist.add(item)
    except FileNotFoundError:
        logger.warning(f"Файл белого списка {whitelist_path} не найден. Фильтрация отключена.")
    return whitelist



# потоковое чтение файлов включая архивы

def generate_lines_from_file(file_path):
    """генератор читает построчно файлы и архивы и обеспечивает минимальное потребление ОЗУ до 512 мегабайт"""
    ext = os.path.splitext(file_path)[1].lower()

    try:
        if ext == '.gz':
            with gzip.open(file_path, 'rt', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    yield line
        elif ext == '.zip':
            with zipfile.ZipFile(file_path, 'r') as z:
                for filename in z.namelist():
                    with z.open(filename) as f:
                        text_f = io.TextIOWrapper(f, encoding='utf-8', errors='ignore')
                        for line in text_f:
                            yield line
        elif ext == '.evtx':
            logger.warning(f"Пропуск {file_path}: поддержка .evtx требует конвертации внешней утилитой.")
            return
        else:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    yield line
    except Exception as e:
        logger.error(f"Ошибка при чтении файла {file_path}: {e}")



# извлечение индикаторов компрометации IoC

class IoCExtractor:
    def __init__(self, config, whitelist):
        self.whitelist = whitelist
        self.patterns = {
            name: re.compile(pattern)
            for name, pattern in config.get('regex_patterns', {}).items()
        }
        # базовая регулярка для извлечения времени события
        self.ts_pattern = re.compile(r'^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}')

    def process_line(self, line):
        """Ищет IoC в строке и возвращает список событий и найденные айпи"""
        events = []
        found_ips = []

        line_stripped = line.strip()
        # исправление бага с пустыми строками
        if not line_stripped:
            return events, found_ips

        # попытка извлечь Timestamp
        ts_match = self.ts_pattern.search(line_stripped)
        timestamp = ts_match.group(0) if ts_match else datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # применяем все правила айпи, Хеши, URL
        for ioc_type, regex in self.patterns.items():
            matches = regex.findall(line_stripped)
            for match in matches:
                if isinstance(match, tuple):
                    match = match[0]

                # фильтрация по белому списку
                if match in self.whitelist:
                    continue

                event = {
                    "Timestamp": timestamp,
                    "Source_IP": match if "ipv4" in ioc_type or "ipv6" in ioc_type else "N/A",
                    "Event_Type": f"Found_{ioc_type}",
                    "Raw_Log_Line": line_stripped[:200]
                }
                events.append(event)

                if "ipv" in ioc_type:
                    found_ips.append(match)

        return events, found_ips



#генерация тестовой среды с полным списком IoC

def setup_test_environment():
    """Создает конфиг (по ТЗ), белый список и тестовый лог-файл."""
    logger.info("Создание тестовой среды...")

    # расширенный конфиг
    config = {
        "regex_patterns": {
            "ipv4": r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}((?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))\b",
            "ipv6": r"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b",
            "md5_hash": r"\b[a-fA-F0-9]{32}\b",
            "sha256_hash": r"\b[a-fA-F0-9]{64}\b",
            "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
            "url": r"(?i)\b((?:https?://|www\d{0,3}[.]|[a-z0-9.\-]+[.][a-z]{2,4}/)(?:[^\s()<>]+|\(([^\s()<>]+|(\([^\s()<>]+\)))*\))+(?:\(([^\s()<>]+|(\([^\s()<>]+\)))*\)|[^\s`!()\[\]{};:'\".,<>?«»“”‘’]))"
        }
    }
    with open('config.json', 'w') as f:
        json.dump(config, f, indent=4)

    # белый список
    with open('whitelist.txt', 'w') as f:
        f.write("127.0.0.1\n192.168.1.10\n10.0.0.5\n")

    # тестовый лог Симуляция атаки брутфорса и загрузки малвари
    with open('logs/test_auth.log', 'w') as f:
        for _ in range(5000):
            f.write("Mar 10 12:00:01 server sshd: Accepted password from 192.168.1.10\n")
        for _ in range(150):
            f.write("Mar 10 12:05:30 server sshd: Failed password from 203.0.113.42\n")  # Пик активности
        for _ in range(50):
            f.write("Mar 10 12:06:15 server sshd: Failed password from 198.51.100.77\n")
        f.write("Mar 10 12:10:00 server AV: Malware detected. Hash: 44d88612fea8a8f36de82e1278abb02f\n")
        f.write("Mar 10 12:11:00 server Proxy: Malicious URL blocked: http://evil-domain.com/payload.exe\n")
        f.write("Mar 10 12:12:00 server Mail: Phishing attempt from badguy@phishing.net\n")

    logger.info("Файлы config.json, whitelist.txt и test_auth.log успешно созданы.")



# ГЛАВНЫЙ ПРОЦЕСС

def main():
    parser = argparse.ArgumentParser(description="LogSecurityAnalyzer - массовый парсинг логов")
    parser.add_argument("input_path", nargs='?', default="logs/", help="Путь к файлу или папке с логами")
    parser.add_argument("--config", default="config.json", help="Путь к файлу конфигурации")
    parser.add_argument("--whitelist", default="whitelist.txt", help="Путь к белому списку")
    parser.add_argument("--output", default="report.csv", help="Файл для сохранения результатов")
    parser.add_argument("--setup", action="store_true", help="Сгенерировать тестовые файлы для проверки")

    args = parser.parse_args()

    if args.setup:
        setup_test_environment()
        return

    config = load_config(args.config)
    if not config:
        logger.error("Работа остановлена: нет конфигурации. Запустите с флагом --setup")
        return

    whitelist = load_whitelist(args.whitelist)
    extractor = IoCExtractor(config, whitelist)

    ip_counter = Counter()
    time_counter = Counter()  # Счетчик для выявления пиков активности по минутам

    total_lines = 0
    total_events = 0
    start_time = time.time()

    with open(args.output, 'w', newline='', encoding='utf-8') as csv_file:
        fieldnames = ['Timestamp', 'Source_IP', 'Event_Type', 'Raw_Log_Line']
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()

        files_to_process = []
        if os.path.isdir(args.input_path):
            for root, _, files in os.walk(args.input_path):
                for file in files:
                    if file.endswith(('.log', '.txt', '.csv', '.gz', '.zip')):
                        files_to_process.append(os.path.join(root, file))
        else:
            if os.path.exists(args.input_path):
                files_to_process.append(args.input_path)
            else:
                logger.error(f"Путь {args.input_path} не найден.")
                return

        for file_path in files_to_process:
            logger.info(f"Обработка файла: {file_path}")

            for line in generate_lines_from_file(file_path):
                total_lines += 1
                events, ips = extractor.process_line(line)

                if events:
                    writer.writerows(events)
                    total_events += len(events)

                    # группировка событий по минутам для гистограммы отбрасываем секунды
                    # "Mar 10 12:05:30" превращается в "Mar 10 12:05"
                    for event in events:
                        minute_bucket = event["Timestamp"].rsplit(':', 1)[0]
                        time_counter[minute_bucket] += 1

                if ips:
                    ip_counter.update(ips)

    elapsed_time = time.time() - start_time
    speed = total_lines / elapsed_time if elapsed_time > 0 else 0

    # вывод сводного отчета
    print("\n" + "=" * 60)
    print(" СВОДНЫЙ ОТЧЕТ ОБ ИНЦИДЕНТАХ (LogSecurityAnalyzer)")
    print("=" * 60)
    print(f"Обработано строк: {total_lines:,}")
    print(f"Найдено подозрительных событий: {total_events:,}")
    print(f"Время работы: {elapsed_time:.2f} сек (Скорость: {speed:,.0f} строк/сек)")

    print("-" * 60)
    print("ТОП-5 АТАКУЮЩИХ IP-АДРЕСОВ (источники инцидентов):")
    for ip, count in ip_counter.most_common(5):
        print(f"  [+] {ip}: {count} событий")

    print("-" * 60)
    print("ПИКИ АКТИВНОСТИ (Топ-5 минут по количеству событий):")
    for time_bucket, count in time_counter.most_common(5):
        print(f"  [!] {time_bucket}: {count} событий")

    print("=" * 60)
    logger.info(f"Полный лог инцидентов сохранен в {args.output}")


if __name__ == "__main__":
    main()