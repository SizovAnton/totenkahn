# Windows console compatibility — v0.1.1 development

## Мета

Етап 1 із 7 на шляху до v1.0: однакова поведінка банера, результатів та діагностики. Це не сертифікація live-збору або Atomic. Після приймання цього етапу залишаться 6 наступних етапів; їхній обсяг погоджується окремо.

## Поведінка

- Windows: кольори дозволені лише якщо поточний потік є терміналом і його консольний дескриптор має ввімкнений VT. Програма не змінює режим консолі.
- Якщо перевірка неможлива або VT вимкнений, результат залишається читабельним текстом без ANSI-стилів. FORCE_COLOR не обходить цю перевірку.
- NO_COLOR вимикає стилі, включно з жирним текстом. TERM=dumb та TTY_COMPATIBLE=0 також обирають звичайний текст.
- Команди зі структурованими результатами при перенаправленні stdout повертають JSON; --json явно обирає JSON. Банер не потрапляє у машинний результат. Допомога та старий текстовий звіт не перетворюються на JSON автоматично.
- Проміжні повідомлення підготовки залежностей при машинному виводі йдуть у stderr.
- Помилки отримують category та next_action. Access denied не вважається доказом втручання антивіруса.

## Підготовка пакета

Зберіть новий candidate зі зміненого коміту через наявний Windows build workflow. Використовуйте повний внутрішній ZIP програми, а не ci-windows діагностику. Перевірте SHA-256 за відповідним build run. Не замінюйте прийнятий пакет v0.1.0.

Приклад нижче: новий пакет розпакований у C:\TotenkahnServer\candidate-v011. Команди запускаються у новому вікні Windows PowerShell. Каталог console-v011 має бути новим.

```powershell
Set-Location 'C:\TotenkahnServer\candidate-v011'
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath '.\totenkahn.exe')) { throw 'Complete candidate package is required' }
$manifest = Get-Content -LiteralPath '.\release-manifest.json' -Raw | ConvertFrom-Json
if ($manifest.version -ne '0.1.1') { throw 'Wrong candidate version' }
New-Item -ItemType Directory -Path 'C:\TotenkahnServer\console-v011' -ErrorAction Stop
```

## 1. Звичайна консоль

```powershell
.\totenkahn.exe dump profiles
if ($LASTEXITCODE -ne 0) { throw 'Profiles failed' }
.\totenkahn-setup.exe --help
if ($LASTEXITCODE -ne 0) { throw 'Setup help failed' }
```

Перевірити: банер v0.1.1, текст читабельний, немає літеральних [1;36m та інших ESC-послідовностей. У старій консолі відсутність кольорів є очікуваною. Повторіть у Windows Terminal, якщо він доступний: кольори допускаються лише при підтримці VT.

## 2. Звичайний текст навіть при примусовому кольорі

Запустіть у окремому PowerShell-вікні, яке після перевірки можна закрити:

```powershell
Set-Location 'C:\TotenkahnServer\candidate-v011'
$env:NO_COLOR = '1'
$env:FORCE_COLOR = '1'
.\totenkahn.exe dump profiles
```

Очікується текст без ANSI і стилів. Це налаштування лише поточного процесу та його дочірніх процесів.

## 3. Машинний результат і помилки

Поверніться до першого вікна:

```powershell
$lines = & '.\totenkahn.exe' dump profiles --json
if ($LASTEXITCODE -ne 0) { throw 'JSON profiles failed' }
$text = $lines -join "`n"
if ($text.Contains([string][char]27)) { throw 'ANSI found in JSON' }
$null = $text | ConvertFrom-Json -ErrorAction Stop
[IO.File]::WriteAllText('C:\TotenkahnServer\console-v011\profiles.json', $text, (New-Object Text.UTF8Encoding($false)))

$lines = & '.\totenkahn.exe' dump import --json
if ($LASTEXITCODE -ne 2) { throw 'Expected syntax error exit 2' }
$result = ($lines -join "`n") | ConvertFrom-Json -ErrorAction Stop
if ($result.category -ne 'invalid_arguments') { throw 'Wrong error category' }
$result | Format-List
```

Очікується один JSON-документ без банера, а помилка пояснює відсутній аргумент source і пропонує --help. Команда імпорту без source нічого не імпортує.

## 4. Повний офлайн-регресійний сценарій

```powershell
.\totenkahn.exe self-test offline --output-dir 'C:\TotenkahnServer\console-v011\offline'
if ($LASTEXITCODE -ne 0) { throw 'Offline acceptance failed; retain reports' }
```

Очікуються всі 5 етапів PASS. Синтетичні файли записуються лише для цього запуску; Atomic не виконується, політики та захист не змінюються.

## Приймання

Передайте результат чотирьох перевірок, скриншот звичайної консолі та offline/report.json. Автоматичні тести з моделлю Windows VT не підтверджують реальний вигляд консолі. До цієї перевірки статус Windows Server 2022 для нового пакета — needs_verification. Публікація та активація пакета — окремі дії після приймання.
