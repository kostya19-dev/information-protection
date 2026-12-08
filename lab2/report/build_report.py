from pathlib import Path
from html import escape
import os
import re
import shutil

from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle, Preformatted, KeepTogether
from reportlab.platypus.tableofcontents import TableOfContents
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

LAB = Path(__file__).resolve().parents[1]
WORK = LAB.parent
OUT = WORK / 'output' / 'pdf' / 'enigma_archive_report.pdf'
OUT.parent.mkdir(parents=True, exist_ok=True)
font_candidates = [Path('C:/Windows/Fonts'), Path('/mnt/c/Windows/Fonts')]
FONT = (Path(os.environ['ENIGMA_FONT_DIR']) if 'ENIGMA_FONT_DIR' in os.environ
        else next((path for path in font_candidates if (path / 'times.ttf').is_file()), font_candidates[0]))
for name, filename in [('TimesRU', 'times.ttf'), ('TimesRU-Bold', 'timesbd.ttf'), ('TimesRU-Italic', 'timesi.ttf'), ('MonoRU', 'consola.ttf')]:
    pdfmetrics.registerFont(TTFont(name, str(FONT / filename)))
pdfmetrics.registerFontFamily('TimesRU', normal='TimesRU', bold='TimesRU-Bold', italic='TimesRU-Italic')

W, H = A4
LEFT, RIGHT, TOP, BOTTOM = 30*72/25.4, 10*72/25.4, 20*72/25.4, 20*72/25.4
WIDTH = W - LEFT - RIGHT
styles = {
    'body': ParagraphStyle('body', fontName='TimesRU', fontSize=12, leading=18.8, alignment=TA_JUSTIFY, firstLineIndent=35.43, spaceAfter=0),
    'h1': ParagraphStyle('h1', fontName='TimesRU-Bold', fontSize=16, leading=20, leftIndent=35.43, spaceAfter=10, keepWithNext=True),
    'h2': ParagraphStyle('h2', fontName='TimesRU-Bold', fontSize=16, leading=20, leftIndent=35.43, spaceBefore=10, spaceAfter=10, keepWithNext=True),
    'center': ParagraphStyle('center', fontName='TimesRU-Bold', fontSize=22, leading=26, alignment=TA_CENTER, spaceAfter=18, keepWithNext=True),
    'caption': ParagraphStyle('caption', fontName='TimesRU', fontSize=12, leading=16, alignment=TA_LEFT, spaceBefore=8, spaceAfter=6, keepWithNext=True),
    'cell': ParagraphStyle('cell', fontName='TimesRU', fontSize=11, leading=14),
    'code': ParagraphStyle('code', fontName='MonoRU', fontSize=9, leading=12, leftIndent=0, spaceBefore=0, spaceAfter=0),
    'formula': ParagraphStyle('formula', fontName='TimesRU', fontSize=12, leading=20, alignment=TA_CENTER, spaceBefore=8, spaceAfter=8),
    'item': ParagraphStyle('item', fontName='TimesRU', fontSize=12, leading=18.8, leftIndent=51, firstLineIndent=-15, spaceAfter=0),
}
story = []
md = []
page = 1

def para(text, style='body'):
    p = Paragraph(text, styles[style])
    if style in ('h1', 'h2') and re.match(r'^\d', text):
        p.tocLevel = 0 if style == 'h1' else 1
    if style == 'center' and text in ('ВВЕДЕНИЕ', 'ЗАКЛЮЧЕНИЕ'):
        p.tocLevel = 0
    story.append(p)
    md.append(text)

def head(text, level=1):
    para(text, 'h1' if level == 1 else 'h2')
    md[-1] = '#' * (level + 1) + ' ' + text

def newpage():
    story.append(PageBreak())
    md.append('\n---\n')

def table(headers, rows, widths, caption):
    para(caption, 'caption')
    values = [[Paragraph('<b>' + escape(str(x)) + '</b>', styles['cell']) for x in headers]]
    values += [[Paragraph(escape(str(x)), styles['cell']) for x in row] for row in rows]
    t = Table(values, colWidths=[WIDTH * x for x in widths], repeatRows=1, hAlign='LEFT')
    t.setStyle(TableStyle([
        ('GRID', (0, 0), (-1, -1), .5, colors.black),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 0), (-1, -1), 7), ('RIGHTPADDING', (0, 0), (-1, -1), 7),
        ('TOPPADDING', (0, 0), (-1, -1), 7), ('BOTTOMPADDING', (0, 0), (-1, -1), 7),
    ]))
    story.extend([t, Spacer(1, 12)])
    md.append('| ' + ' | '.join(headers) + ' |')
    md.append('|' + '|'.join([' --- '] * len(headers)) + '|')
    md.extend('| ' + ' | '.join(str(x) for x in row) + ' |' for row in rows)

source = '\n'.join(path.read_text(encoding='utf-8') for path in sorted((LAB / 'code/src').glob('*.go')) if not path.name.endswith('_test.go'))

def function(signature):
    start = source.index(signature)
    lines = source[start:].splitlines()
    end = next(i for i, line in enumerate(lines) if line == '}')
    return '\n'.join(lines[:end+1])

def listing(text, caption, number=False):
    lines = text.expandtabs(4).splitlines()
    if number:
        lines = [f'{i:2}  {line}' for i, line in enumerate(lines, 1)]
    for line in lines:
        if pdfmetrics.stringWidth(line, 'MonoRU', 9) > WIDTH - 22:
            raise ValueError('Слишком длинная строка листинга: ' + line)
    code = Table([[Preformatted('\n'.join(lines), styles['code'])]], colWidths=[WIDTH-12], hAlign='LEFT')
    code.setStyle(TableStyle([('BOX',(0,0),(-1,-1),.5,colors.black),('LEFTPADDING',(0,0),(-1,-1),7),('RIGHTPADDING',(0,0),(-1,-1),7),('TOPPADDING',(0,0),(-1,-1),7),('BOTTOMPADDING',(0,0),(-1,-1),7)]))
    story.append(KeepTogether([Paragraph(caption, styles['caption']), code, Spacer(1,10)]))
    md.append(caption)
    md.extend(['```', text, '```'])

def title_page(c, doc):
    pass

def footer(c, doc):
    c.saveState()
    c.setFont('TimesRU', 12)
    c.drawCentredString(LEFT+WIDTH/2, 30, str(doc.page))
    c.restoreState()

story.append(Spacer(1, 1))
md.extend(['# Отчёт по лабораторной работе № 2', 'Студент: Атаев К. А.', 'Группа: ИУ7-72Б', 'Преподаватель: Ю. С. Руденкова', 'Москва, 2026'])
newpage()
para('СОДЕРЖАНИЕ', 'center')
toc = TableOfContents()
toc.dotsMinLevel = 0
toc.levelStyles = [
    ParagraphStyle('toc0', fontName='TimesRU-Bold', fontSize=12, leading=18.8, spaceBefore=9),
    ParagraphStyle('toc1', fontName='TimesRU', fontSize=12, leading=18.8, leftIndent=18),
]
story.append(toc)

newpage()
para('ВВЕДЕНИЕ', 'center')
para('Цель работы - расширить электронную модель «Энигмы» для потокового шифрования архивов ZIP и TAR с контролем целостности.')
para('В первой лабораторной программа обрабатывала произвольный файл тремя роторами. Во второй используются четыре ротора, выбираемые из набора, настраиваемая панель и рефлектор. Добавлены выбор файлов внутри архива, HMAC-SHA256 и поиск неизвестной пары панели по известному фрагменту.')
para('Проверке подлежат восстановление содержимого и структуры архива, обработка пустых и коротких файлов, а также отказ при неверном ключе и повреждении данных. Большие файлы должны обрабатываться без загрузки архива целиком в оперативную память.')

newpage()
head('1 Роторная модель')
head('1.1 Настройки машины', 2)
para('Алфавит содержит 256 значений байта. В машине установлены четыре разных ротора из восьми доступных. Их порядок и начальные позиции задаются слева направо. Позиции изменяются по модулю 256.')
para('Для каждого ротора строка «ключ::rotorN» хешируется алгоритмом SHA-256. Первые восемь байтов хеша задают состояние math/rand, который строит перестановку 256 контактов. Обратная перестановка вычисляется при создании ротора. Зарубка определяется отдельной меткой «notchN».')
para('Коммутационная панель задаётся списком непересекающихся пар байтов в шестнадцатеричной записи. Например, 4b-50 меняет местами значения 0x4B и 0x50. Остальные контакты соединены напрямую. Пересечения и пары одинаковых контактов отклоняются.')
para('Параметр -reflector выбирает один из трёх рефлекторов. Каждый строится по ключу и своему номеру: случайная перестановка разбивается на 128 пар. Поэтому рефлектор не имеет неподвижных точек и повторное отражение возвращает исходный байт.')
head('1.2 Проход сигнала и поворот', 2)
para('Перед каждым байтом правый ротор поворачивается на одну позицию. Если один из трёх правых роторов находится на зарубке, поворачиваются он сам и его левый сосед. Все зарубки проверяются до изменения позиций. Такое правило допускает двойной шаг двух средних роторов.')
para('Сигнал проходит панель, четыре ротора справа налево, рефлектор, обратную проводку роторов слева направо и панель ещё раз. Для проводки W и позиции p прямой и обратный проходы имеют вид:')
para('F<sub>p</sub>(x) = W(x + p) - p; &nbsp; B<sub>p</sub>(x) = W<super>-1</super>(x + p) - p.', 'formula')
para('Все операции над контактами выполняются по модулю 256. Если P - панель, H - рефлектор, T - прямой проход через роторы, то E = P · T<super>-1</super> · H · T · P. Из P² = H² = I следует E² = I. Расшифровка повторяет шифрование с теми же настройками и последовательностью шагов.')
listing(function('func (m *machine) process'), 'Листинг 1.1 - Преобразование буфера')
head('1.3 Начальное состояние потока', 2)
para('Каждое шифрование создаёт случайную соль длиной 16 байт. Она хранится открыто в заголовке. Смещение позиций вычисляется как HMAC-SHA256 от метки назначения, соли и номера потока. Первые четыре байта результата прибавляются к заданным позициям роторов.')
para('Для целого архива номер потока равен нулю. При выборочной обработке для каждого файла создаётся отдельная машина с номером записи архива плюс один. Между блоками одного файла состояние машины сохраняется.')

newpage()
head('2 Обработка архивов и контроль целостности')
head('2.1 Полное и выборочное шифрование', 2)
para('Без параметра -select входной ZIP или TAR обрабатывается как единый поток байтов. Заголовки и содержимое шифруются вместе. После расшифровки архив совпадает с исходным побайтно, включая сжатые данные и служебные записи.')
para('При использовании -select архив читается по записям. Содержимое выбранных обычных файлов проходит через роторную машину. Остальные записи копируются. Каталог с извлечёнными файлами не создаётся.')
para('Для ZIP используется archive/zip. Выбранная запись читается через File.Open и заново записывается с её заголовком. Несжатое содержимое шифруется до записи. Невыбранные записи копируются методом Copy, сохраняющим их сжатые данные. Сохраняются порядок, имена, комментарий архива, комментарии записей, режимы доступа и временные метки.')
para('Для TAR применяются последовательные Reader и Writer из archive/tar. Заголовки передаются в выходной архив, данные выбранных записей преобразуются. Имена, каталоги и ссылки не переименовываются; программа не переходит по ссылкам.')
para('В выборочном режиме сохраняются содержимое и поддерживаемые стандартной библиотекой метаданные. Сам архив пересобирается: сжатое представление ZIP и служебное выравнивание TAR могут отличаться. Поддерживается несжатый TAR; TAR.GZ не обрабатывается.')
head('2.2 Формат контейнера', 2)
para('Зашифрованный результат хранится в контейнере EGM. Его структура приведена в таблице 2.1. В выборочном режиме тело контейнера является ZIP/TAR с преобразованными данными выбранных записей. Имена и метаданные в этом режиме открыты.')
table(['Поле', 'Размер', 'Содержимое'], [
    ('Сигнатура', '8 байт', 'ENIGMA2 и байт перевода строки'),
    ('Длина заголовка', '4 байта', 'Беззнаковое число, big-endian'),
    ('Заголовок', 'До 64 КиБ', 'JSON: формат, соль, список выбранных имён'),
    ('Тело', 'Переменный', 'Полностью зашифрованный поток или пересобранный архив'),
    ('Тег', '32 байта', 'HMAC-SHA256 от всех предыдущих полей'),
], [.25,.20,.55], 'Таблица 2.1 - Поля контейнера EGM')
para('До выделения памяти проверяются сигнатура и длина JSON. Соль должна содержать 16 байт; формат допускает значения zip и tar. Повторные и пустые имена в списке выбора отклоняются. Ключ и настройки роторов в заголовок не записываются.')
head('2.3 Проверка HMAC и сохранение результата', 2)
para('Ключ аутентификации получается отдельным вызовом HMAC-SHA256. Вход включает метку «enigma2/auth», соль и JSON с номерами роторов, позициями, рефлектором и панелью; ключом HMAC служит строковый ключ пользователя. Пары панели перед этим упорядочиваются, поэтому перестановка одинаковых пар в командной строке не меняет настройки.')
para('При расшифровке программа читает тело блоками, вычисляет HMAC и сохраняет снимок шифротекста во временный файл. Сравнение тегов выполняется функцией hmac.Equal. Только после совпадения тегов начинается преобразование снимка. Благодаря этому изменившийся во время чтения исходный файл не подменяет уже проверенные данные.')
para('Результат записывается во второй временный файл. После успешной обработки, Sync и Close он переименовывается в выходной путь. При неверном ключе, настройках или повреждении контейнера прежний выходной файл сохраняется. Временные файлы удаляются при штатном завершении и обработанных ошибках.')
head('2.4 Память и граничные случаи', 2)
para('Размер буфера чтения равен 64 КиБ. Последний блок может быть короче; обрабатываются только прочитанные байты. Пустой файл не вызывает шагов роторов, однобайтовый вызывает один шаг. Размер данных внутри записи при преобразовании не меняется.')
para('Объём памяти для содержимого не зависит от размера архива. ZIP дополнительно хранит центральный каталог в памяти, поэтому расход памяти растёт с числом записей и длиной их метаданных. Для проверки HMAC требуется место на диске под снимок шифротекста и временный результат.')
para('Отсутствующее имя, выбор каталога или ссылки, повторное имя выбранной записи и совпадение входа с выходом приводят к ошибке. Совпадение файлов проверяется через os.SameFile, в том числе для жёстких ссылок.')

newpage()
head('3 Криптоанализ по известному фрагменту')
head('3.1 Условия атаки', 2)
para('Реализован перебор одной неизвестной пары коммутационной панели. Предполагается, что известны ключ проводки, четыре ротора, их позиции, рефлектор, остальные пары панели и начальный фрагмент исходного архива. Соль считывается из открытого заголовка контейнера.')
para('Атака применяется к полному шифрованию. Файл -known содержит известные байты с начала исходного архива, а не произвольный участок. Допустимая длина фрагмента - от 1 до 4096 байт.')
head('3.2 Перебор пары', 2)
para('Сначала для каждого известного байта строится таблица преобразования роторов с рефлектором без панели. Затем перебираются пары свободных контактов. Для каждой пары проверяется равенство P(C<sub>i</sub>(P(x<sub>i</sub>))) = y<sub>i</sub> на всём известном фрагменте.')
para('Без известных пар число вариантов равно C(256, 2) = 32 640. Вариант отклоняется при первом несовпадении. Все совпавшие пары считаются кандидатами; при коротком фрагменте их может быть несколько. Программа показывает число кандидатов и первые двадцать пар.')
para('В демонстрации зашифрован ZIP с единственной парой 4b-50. Атаке переданы первые 30 байт исходного ZIP, включающие его локальный заголовок. Результат фактического запуска:')
import json
results = json.loads((LAB / 'code/out/demo/results.json').read_text(encoding='utf-8'))
attack_result = next(item['result'] for item in results if item['check'].startswith('Атака'))
listing(attack_result, 'Листинг 3.1 - Результат поиска пары')
para('Поиск не восстанавливает произвольный неизвестный ключ и полный набор соединений. HMAC в подборе не используется: сравниваются известный открытый текст и шифротекст. HMAC обнаруживает изменения контейнера, но не устраняет слабость роторной модели при известных настройках.')

newpage()
head('4 Реализация и запуск')
head('4.1 Состав программы', 2)
para('Программа написана на Go с использованием стандартной библиотеки. Для сборки нужен Go 1.22 или новее. Проверка выполнена в Ubuntu 24.04 через WSL с Go 1.27.1.')
table(['Файл в code/src', 'Назначение'], [
    ('machine.go', 'Роторы, панель, разбор настроек, потоковое преобразование'),
    ('container.go', 'Формат EGM, HMAC, временные файлы и сохранение'),
    ('archive.go', 'Чтение и запись ZIP/TAR, выбор файлов'),
    ('attack.go', 'Перебор одной пары по известному префиксу'),
    ('main.go', 'Аргументы командной строки и сообщения'),
    ('enigma_test.go', 'Автоматические проверки'),
], [.34,.66], 'Таблица 4.1 - Исходные файлы')
head('4.2 Параметры командной строки', 2)
table(['Флаг', 'Назначение'], [
    ('-e / -d / -attack', 'Один из трёх режимов: шифрование, расшифровка, атака'),
    ('-key', 'Непустой строковый ключ'),
    ('-rotors', 'Четыре разных номера 1..8; по умолчанию 1,2,3,4'),
    ('-pos', 'Четыре числа 0..255; по умолчанию 0,0,0,0'),
    ('-reflector', 'Номер 1..3; по умолчанию 1'),
    ('-plug', 'Непересекающиеся пары в hex; по умолчанию пустая панель'),
    ('-in / -out', 'Входной и выходной файлы'),
    ('-format', 'zip или tar; по умолчанию расширение входа'),
    ('-select', 'Точное имя файла в архиве; можно повторять'),
    ('-known', 'Файл с известным префиксом для атаки'),
    ('-h', 'Справка'),
], [.28,.72], 'Таблица 4.2 - Аргументы CLI')
para('При расшифровке ключ, порядок роторов, позиции, панель и рефлектор должны совпадать с настройками шифрования. Формат и список файлов берутся из проверенного заголовка. Каталог выходного файла должен существовать.')
head('4.3 Команды запуска', 2)
listing('go build -o out/enigma ./src\ngo test ./... -v\ngo vet ./...\npython3 tests/demo.py', 'Листинг 4.1 - Сборка и проверка из каталога code')
listing('./out/enigma -e -key SECRET \\\n    -in data.zip -out data.egm\n./out/enigma -d -key SECRET \\\n    -in data.egm -out restored.zip', 'Листинг 4.2 - Полное шифрование и расшифровка')
listing('./out/enigma -e -key SECRET \\\n    -in data.tar -out selected.egm \\\n    -select folder/a.txt -select folder/b.bin\n./out/enigma -d -key SECRET \\\n    -in selected.egm -out restored.tar', 'Листинг 4.3 - Выборочное шифрование и расшифровка')
para('Переносы со знаком обратной косой черты предназначены для оболочки Linux. В PowerShell команда записывается одной строкой. Для демонстрации нужен Python 3.11 или новее; примеры создаются скриптом tests/demo.py в каталоге out/demo.')

newpage()
head('5 Проверка программы')
head('5.1 Автоматические и файловые проверки', 2)
para('Модульные тесты проверяют преобразование, шаг роторов, обработку архивов, проверку подлинности и CLI. Команды go test ./... -v и go vet ./... завершились успешно.')
table(['Проверка', 'Результат'], [
    ('Размеры 0, 1, 255, 256, 65 535, 65 536, 65 537 и 262 400 байт', 'Исходные данные восстановлены'),
    ('Порции по 13 байт и цельный буфер', 'Одинаковый шифротекст'),
    ('Проводка, рефлектор, панель', 'Проверены обратимость и парность'),
    ('Четыре ротора', 'Проверены переносы, двойные шаги и 255 → 0'),
    ('ZIP/TAR целиком и выборочно', 'Сохранены содержимое, порядок и проверяемые метаданные'),
    ('Пустые архивы, каталоги и ссылки', 'Восстановлены; выбор не-файла отклонён'),
    ('Неверные ключ, позиции, порядок роторов, панель и рефлектор', 'Отказ по HMAC; прежний выход сохранён'),
    ('Изменение тела/тега, обрезка, лишний байт, неверный заголовок', 'Контейнер отклонён'),
    ('Ошибочные параметры и совпадение файлов', 'Ошибка; вход сохранён'),
    ('Известный заголовок ZIP', 'Найдена исходная пара панели'),
], [.58,.42], 'Таблица 5.1 - Автоматические проверки')
para('Файловая демонстрация создаёт ZIP и TAR с пустой записью, одним байтом, двоичными данными длиной 262 400 байт и текстом. Для полного режима сравниваются SHA-256 архивов, для выборочного - содержимое всех записей. Дополнительно проверяются неверный ключ и изменение байта контейнера.')
table(['Запуск', 'Результат'], [
    (item['check'], item['result']) for item in results if not item['check'].startswith('Атака')
], [.47,.53], 'Таблица 5.2 - Результаты tests/demo.py')
head('5.2 Расход памяти', 2)
para('Скрипт tests/measure.py создаёт TAR с одним файлом из нулевых байтов размером 8 и 64 МиБ. Утилита /usr/bin/time измеряет максимальный RSS отдельного процесса программы. Для обоих размеров выполняются полное и выборочное шифрование, затем расшифровка с проверкой результата.')
memory = json.loads((LAB / 'code/out/memory.json').read_text())
table(['Данные', 'Режим', 'Операция', 'RSS, КиБ', 'Время, с'], [
    (str(item['mib']) + ' МиБ', 'Полный' if item['mode']=='full' else 'Выборочный', 'Шифр.' if item['operation']=='encrypt' else 'Расшифр.', str(item['rss_kib']), str(item['seconds']))
    for item in memory
], [.18,.25,.20,.20,.17], 'Таблица 5.3 - Измерения в WSL')
min_rss = min(item['rss_kib'] for item in memory)
max_rss = max(item['rss_kib'] for item in memory)
para(f'При увеличении содержимого архива в восемь раз максимальный RSS остался в диапазоне {min_rss}–{max_rss} КиБ. Эти измерения подтверждают потоковую обработку содержимого для проверенных сценариев. Они не характеризуют ZIP с большим числом записей: память его центрального каталога зависит от их количества.')

newpage()
para('ЗАКЛЮЧЕНИЕ', 'center')
para('Реализована четырёхроторная «Энигма» с выбором роторов, рефлектора и пар коммутационной панели. Программа обрабатывает ZIP и TAR блоками по 64 КиБ и позволяет шифровать заданные файлы внутри архива.')
para('Полный режим восстанавливает исходный архив побайтно. В выборочном режиме восстановлены содержимое и структура тестовых архивов. HMAC проверяет заголовок и тело контейнера; ошибки ключа и повреждение данных не заменяют прежний выходной файл.')
para('По известному 30-байтовому заголовку ZIP восстановлена одна неизвестная пара панели. Проверены пустые и короткие файлы, ошибки CLI и расход памяти на данных до 64 МиБ. Модель остаётся учебной: генерация проводки через math/rand и известные настройки допускают перебор, а способ получения ключа HMAC не замедляет подбор слабых паролей.')

class ReportDoc(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        if hasattr(flowable, 'tocLevel'):
            text = flowable.getPlainText()
            key = 'heading-' + str(self.seq.nextf('heading'))
            self.canv.bookmarkPage(key)
            self.notify('TOCEntry', (flowable.tocLevel, text, self.page, key))

doc = ReportDoc(str(OUT), pagesize=A4, leftMargin=LEFT, rightMargin=RIGHT, topMargin=TOP, bottomMargin=BOTTOM,
                title='Лабораторная работа № 2. Потоковое шифрование архивов', author='Атаев К. А.')
doc.multiBuild(story, onFirstPage=title_page, onLaterPages=footer)
from pypdf import PdfReader, PdfWriter
title = PdfReader(str(LAB / 'report/images/titlepage.pdf'))
assert len(title.pages) == 1
assert 'ИУ7-72Б' in title.pages[0].extract_text()
writer = PdfWriter(clone_from=str(OUT))
writer.remove_page(0)
writer.insert_page(title.pages[0], 0)
with OUT.open('wb') as stream:
    writer.write(stream)
reader = PdfReader(str(OUT))
assert 'СОДЕРЖАНИЕ' in reader.pages[1].extract_text()
assert 'ВВЕДЕНИЕ' in reader.pages[2].extract_text()
assert 'ЗАКЛЮЧЕНИЕ' in reader.pages[-1].extract_text()
for level, text, number, key in toc._entries:
    assert text in reader.pages[number-1].extract_text(), (number, text)
(LAB / 'report/report.md').write_text('\n\n'.join(md), encoding='utf-8')
shutil.copy2(OUT, LAB / 'report/report.pdf')
print(f'Created {OUT}; pages={len(reader.pages)}')
