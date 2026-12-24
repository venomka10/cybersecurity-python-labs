# Лабораторна робота №2 - Розробка консольних утиліт для задач кібербезпеки

## Варіант
- Номер варіанта: 15
- Назва: Аудитор логів використання привілейованих команд (Sudo / Privileged Access)

## Встановлення залежностей
З кореня репозиторію в активованому віртуальному середовищі `.venv`:

```powershell
pip install -r requirements.txt
```

## Структура вхідних даних (data_v15)
- `labs/lab02/data/data_v15/sudo.log` - журнал запусків команд через `sudo` (12 записів).
- `labs/lab02/data/data_v15/alert_commands.txt` - список потенційно небезпечних команд (`chmod 777`, `nc`, `nmap`, `dd`, `/etc/shadow`).

## Приклади запуску

Демонстрація класів Завдання 1:
```powershell
python -m labs.lab02.main demo
```

Аналіз журналу `sudo.log` (Завдання 2):
```powershell
python -m labs.lab02.main analyze --sudo-log labs/lab02/data/data_v15/sudo.log --alert-commands labs/lab02/data/data_v15/alert_commands.txt --out-json labs/lab02/data/sudo_audit_report.json --log-level INFO
```

## Параметри CLI для команди analyze
- `--sudo-log` - шлях до файлу журналу `sudo.log` (за замовчуванням `labs/lab02/data/data_v15/sudo.log`).
- `--alert-commands` - шлях до файлу зі списком небезпечних команд або перелік через кому.
- `--out-json` - шлях до вихідного JSON-звіту.
- `--log-level` - рівень логування (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`).

## Поведінка при помилках
Якщо вказано неіснуючий файл журналу або порожній/некоректний список команд, програма логує повідомлення з рівнем `ERROR` і завершує роботу з кодом `1`.