from pathlib import Path
from html import escape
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
OUT = WORK / 'output' / 'pdf' / 'enigma_report.pdf'
OUT.parent.mkdir(parents=True, exist_ok=True)
FONT = Path('C:/Windows/Fonts')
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
    global page
    if page in (1, 2, 3, 4, 6, 11):
        story.append(PageBreak())
    page += 1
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

source = (LAB / 'code/src/enigma.go').read_text(encoding='utf-8')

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
md.extend(['# Отчёт по лабораторной работе № 1', 'Студент: Атаев К. А.', 'Группа: ИУ7-72Б', 'Преподаватель: Ю. С. Руденкова', 'Москва, 2026'])
newpage()
para('СОДЕРЖАНИЕ', 'center')
toc = TableOfContents()
toc.dotsMinLevel = 0
toc.levelStyles = [
    ParagraphStyle('toc0',fontName='TimesRU-Bold',fontSize=12,leading=18.8,spaceBefore=9,leftIndent=0),
    ParagraphStyle('toc1',fontName='TimesRU',fontSize=12,leading=18.8,spaceBefore=0,leftIndent=18),
]
story.append(Spacer(1,16))
story.append(toc)

newpage()
para('ВВЕДЕНИЕ', 'center')
para('Роторная шифровальная машина позволяет рассмотреть, как последовательность обратимых подстановок образует зависящее от состояния преобразование. При обработке данных положение роторов изменяется, поэтому для восстановления сообщения необходимо воспроизвести не только схему соединений, но и начальное состояние машины.')
para('Цель работы - реализовать на языке Go электронный аналог «Энигмы», который шифрует и расшифровывает файлы произвольного содержимого. Отдельное требование задания состоит в корректной обработке файлов длиной ноль и один байт.')
para('Для выполнения работы поставлены следующие задачи:')
for item in [
    '1) выбрать представление данных, позволяющее обрабатывать двоичные файлы без изменения их формата на входе;',
    '2) определить устройство роторов, панели и рефлектора, а также правила изменения состояния;',
    '3) реализовать консольную программу и обработку ошибок работы с файлами;',
    '4) проверить восстановление исходных данных и отдельно исследовать граничные случаи.']:
    para(item, 'item')
para('Критерием корректности служит побайтовое равенство исходного и расшифрованного файлов при одинаковом ключе и одинаковых начальных позициях. Проверка выполняется автоматически, чтобы результат не зависел от возможности прочитать содержимое файла как текст.')

newpage()
head('1 Аналитическая часть')
head('1.1 Представление данных и состав машины', 2)
para('Входной файл рассматривается как последовательность элементов множества {0, 1, ..., 255}. Один входной байт преобразуется ровно в один выходной. Такое представление одинаково подходит для текста UTF-8, изображений, архивов и данных, содержащих нулевые байты.')
para('Машина состоит из трёх роторов, рефлектора и коммутационной панели. Проводка ротора представляет собой перестановку 256 контактов. Для обратного прохода хранится обратная перестановка. Рефлектор соединяет все контакты в 128 пар, а панель меняет местами 20 пар значений; остальные значения панель пропускает без изменения.')
para('Сигнал проходит роторы сначала справа налево, затем после рефлектора возвращается слева направо. Поворот роторов перед каждым байтом меняет действующую подстановку. Таким образом, состояние машины зависит от номера обрабатываемого байта.')
head('1.2 Формирование конфигурации по ключу', 2)
para('Строковый ключ используется для детерминированного построения проводки, зарубок и пар контактов. Для каждого компонента вычисляется SHA-256 от строки «ключ::метка». Первые восемь байтов хеша задают начальное состояние отдельного генератора math/rand; перестановка получается вызовом Perm(256).')
para('Начальные позиции задаются отдельно от ключа. Запись AAA соответствует позициям 0,0,0; числовая запись допускает любые значения от 0 до 255. Кольцевые установки фиксированы в нуле. Модель предназначена для изучения роторного преобразования: формат не содержит контроля подлинности или проверки правильности ключа.')

newpage()
head('2 Конструкторская часть')
head('2.1 Преобразование и обратимость', 2)
para('Пусть W - проводка одного ротора, p - его положение. Сдвиг контакта на входе и противоположный сдвиг на выходе дают следующие функции прямого и обратного прохода:')
para('F<sub>p</sub>(x) = (W((x + p) mod 256) - p) mod 256. &nbsp; (2.1)', 'formula')
para('B<sub>p</sub>(x) = (W<super>-1</super>((x + p) mod 256) - p) mod 256. &nbsp; (2.2)', 'formula')
para('Обозначим панель через P, рефлектор через H, а прямой проход через все три ротора при фиксированном состоянии s - через T<sub>s</sub>. Композиция функций читается справа налево:')
para('E<sub>s</sub> = P · T<sub>s</sub><super>-1</super> · H · T<sub>s</sub> · P. &nbsp; (2.3)', 'formula')
para('Для попарных соединений P² = I и H² = I, поэтому E<sub>s</sub>² = I. Порядок поворотов не зависит от входных значений. При одинаковых начальных настройках состояния машины на соответствующих байтах совпадают, и повторная обработка восстанавливает файл.')
head('2.2 Поворот роторов', 2)
para('Перед шагом проверяются зарубки среднего и правого роторов. Правый ротор поворачивается всегда. Средний поворачивается при зарубке правого или собственной зарубке; левый - при зарубке среднего. Все позиции вычисляются по модулю 256.')
para('Если средний ротор сначала сдвинулся к своей зарубке из-за правого, то на следующем байте он сдвинется ещё раз вместе с левым. Это двойной шаг среднего ротора. Такое правило отличается от обычного счётчика с переносом только при переполнении.')

newpage()
head('2.3 Интерфейс и обработка файлов', 2)
para('Программа запускается из командной строки. Параметры представлены в таблице 2.1. Режим влияет на сообщение о выполненной операции; функция преобразования для шифрования и расшифровки одна и та же.')
table(['Параметр', 'Значение и назначение'], [
    ('-mode', 'enc - шифрование; dec - расшифровка. По умолчанию enc.'),
    ('-key', 'Обязательная непустая строка, задающая конфигурацию машины.'),
    ('-pos', 'Три буквы A-Z либо три числа 0..255 через запятую. Порядок: левый, средний, правый. По умолчанию AAA.'),
    ('-in', 'Обязательный путь к исходному файлу.'),
    ('-out', 'Обязательный путь к результату в существующем каталоге.'),
    ('-h', 'Вывод справки по параметрам.')
], [.22, .78], 'Таблица 2.1 - Параметры запуска')
para('Общий порядок работы включает проверку аргументов, открытие входного файла, создание временного выходного файла и последовательное преобразование блоков. После успешной записи временный файл переносится на заданный путь результата.')
para('Совпадение входного и выходного файлов проверяется по сведениям файловой системы. Такой путь отклоняется, чтобы сохранить оригинал. При ошибке программа выводит её причину и завершается с кодом 1. Пустой ключ, неизвестный режим и позиции вне диапазона также отклоняются.')

newpage()
head('3 Технологическая часть')
head('3.1 Средства разработки и структура программы', 2)
para('Реализация использует Go 1.22 или новее и только стандартную библиотеку. Для разбора аргументов применяется flag, для файловых операций - os и io, для получения конфигурации - crypto/sha256, encoding/binary и math/rand. Проверка выполнена в Ubuntu через WSL с Go 1.27.1.')
para('Исходный код расположен в code/src/enigma.go, модульные тесты - в code/src/enigma_test.go. Каталог code/tests содержит отдельную программу демонстрации и исходные, зашифрованные и восстановленные файлы. Структуры Rotor и Enigma хранят проводку и текущее состояние машины.')
head('Прямой и обратный проход через ротор', 2)
para('В листинге 3.1 приведены методы из исходного кода. Тип byte обеспечивает арифметику по модулю 256. Обратная проводка строится одновременно с прямой, поэтому обратный проход выполняется за постоянное время.')
listing(function('func (r *Rotor) forward') + '\n\n' + function('func (r *Rotor) backward'), 'Листинг 3.1 - Преобразования одного ротора')
para('Сдвиг позиции применяется как к входному, так и к выходному контакту. Если состояние ротора не меняется между двумя вызовами, выполнение backward после forward возвращает исходный байт. Это свойство проверяется для всех 256 позиций и всех 256 значений.')

newpage()
head('3.2 Преобразование байта', 2)
para('В листинге 3.2 показаны поворот роторов и полный маршрут сигнала. Обе зарубки проверяются до изменения позиций, поэтому результат не зависит от порядка выполнения последующих приращений.')
step = function('func (e *Enigma) stepRotors')
step = '\n'.join(line for line in step.splitlines() if not line.strip().startswith('//'))
listing(step + '\n\n' + function('func (e *Enigma) processByte'), 'Листинг 3.2 - Смена состояния и обработка байта')
para('Метод Process вызывает processByte для каждого элемента буфера. Один экземпляр Enigma используется на протяжении всего файла. Создавать новую машину на каждый блок нельзя: это сбросило бы позиции и изменило результат обработки.')

newpage()
head('3.3 Потоковая обработка', 2)
para('Метод Transform читает блоки размером до 64 КиБ и обрабатывает только реально полученные байты. В листинге 3.3 приведён его полный код. Неполная запись и ошибки чтения не игнорируются.')
listing(function('func (e *Enigma) Transform'), 'Листинг 3.3 - Преобразование потока')
para('Данные, возвращённые одновременно с io.EOF, сначала обрабатываются. Для пустого файла n равно нулю: запись байтов и шаги роторов не выполняются. Для однобайтового файла обрабатывается срез длины один. Время работы составляет O(n), дополнительная память не зависит от размера файла.')

newpage()
head('3.4 Методика проверки', 2)
para('Проверка включает обратимость на наборах данных, свойства отдельных узлов и поведение файлового интерфейса. Каждый цикл шифрования и расшифровки начинается с двух новых машин с одинаковыми настройками. Основные результаты приведены в таблице 3.1.')
table(['Проверка', 'Данные или условие', 'Результат'], [
    ('Пустой файл', '0 байт', 'Восстановлен; длина 0'),
    ('Один байт', '0x00 и 0xFF; в демонстрации 0x41', 'Байт восстановлен'),
    ('Текст', 'Русские буквы, переводы строк', 'Побайтовое совпадение'),
    ('Полный алфавит', 'Все байты от 0 до 255', 'Все значения восстановлены'),
    ('Несколько блоков', '262 400 байт; разные позиции', 'Побайтовое совпадение'),
    ('Разбиение на блоки', 'Целиком и порциями по 13 байт', 'Одинаковый шифротекст'),
    ('Механика', 'Зарубки, двойной шаг, 255 → 0', 'Ожидаемые позиции'),
    ('Проводка', 'Все позиции и контакты роторов', 'Обратный проход отменяет прямой'),
    ('Ошибки', 'Неверные флаги, ошибки чтения и записи', 'Ошибка возвращена'),
    ('Совпадение путей', 'Один файл на входе и выходе', 'Отклонено; оригинал сохранён'),
], [.26, .43, .31], 'Таблица 3.1 - Выполненные автоматические проверки')
para('Команда go test ./... -v завершилась успешно; go vet ./... не выявила замечаний. Сборка make build также завершилась успешно. Изменение ключа или начальных позиций в тесте не восстанавливает оригинал, но сама программа не умеет распознавать неверные настройки.')

newpage()
head('3.5 Результаты запусков', 2)
para('Демонстрация запускается командой go run ./tests из каталога code. Она последовательно шифрует четыре файла, расшифровывает их и сравнивает содержимое с оригиналами. Получены следующие результаты:')
names = ['test1.txt', 'test2.txt', 'test3.txt', 'all_bytes.bin']
demo_lines = []
for name in names:
    original = (LAB / 'code/tests/src' / name).read_bytes()
    encrypted = (LAB / 'code/tests/enc' / (name + '.enc')).read_bytes()
    restored = (LAB / 'code/tests/dec' / name).read_bytes()
    assert original == restored and len(original) == len(encrypted)
    demo_lines.append(f'OK: {name}, восстановлено {len(original)} байт')
listing('\n'.join(demo_lines), 'Листинг 3.4 - Результаты демонстрационных проверок', False)
para('Первые 16 байтов двоичного примера до обработки, после шифрования и после расшифровки показаны в листинге 3.5. Значения взяты из сохранённых файлов; сравнение выполняется для всех 256 байтов.')
hex_lines = []
for label, path in [('Исходный:', 'src/all_bytes.bin'), ('Шифротекст:', 'enc/all_bytes.bin.enc'), ('Восстановленный:', 'dec/all_bytes.bin')]:
    data = (LAB / 'code/tests' / path).read_bytes()
    hex_lines += [label, data[:16].hex(' ')]
listing('\n'.join(hex_lines), 'Листинг 3.5 - Шестнадцатеричное представление данных', False)
para('Пример запуска для текстового файла приведён в листинге 3.6. Обе команды используют один ключ и исходную позицию AAA. Файл in/file.txt содержит 207 байт; сравнение с out/file_dec.txt командой cmp завершилось с кодом 0.')
listing('go run ./src -mode enc -key SECRET -pos AAA\n    -in in/file.txt -out out/file_enc.bin\ngo run ./src -mode dec -key SECRET -pos AAA\n    -in out/file_enc.bin -out out/file_dec.txt', 'Листинг 3.6 - Команды запуска (каждая записывается одной строкой)', False)

newpage()
para('ЗАКЛЮЧЕНИЕ', 'center')
para('В работе реализована консольная программа на Go, которая преобразует произвольный файл с помощью байтовой роторной модели. В состав машины входят три ротора с прямой и обратной проводкой, попарный рефлектор и коммутационная панель. Ключ задаёт конфигурацию соединений, а отдельный параметр определяет начальные позиции.')
para('Обратимость обеспечивается симметричным маршрутом сигнала и воспроизведением одной последовательности состояний при шифровании и расшифровке. Для смены состояния реализованы зарубки и двойной шаг среднего ротора. Обработка блоками по 64 КиБ позволяет работать с файлами без их полной загрузки в память.')
para('Автоматические проверки подтвердили восстановление текста, всех значений байта и данных размером больше буфера. Пустой файл остаётся пустым, а однобайтовый восстанавливается без изменения размера. Дополнительно проверены проводка, переходы роторов, независимость результата от разбиения на блоки и обработка ошибок.')
para('Таким образом, требования задания выполнены: программа поддерживает шифрование и расшифровку произвольного файла, в том числе граничных размеров. Полученная реализация служит учебным примером обратимого преобразования с изменяемым состоянием.')

class ReportDoc(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        if hasattr(flowable, 'tocLevel'):
            text = flowable.getPlainText()
            key = 'heading-' + str(self.seq.nextf('heading'))
            self.canv.bookmarkPage(key)
            self.notify('TOCEntry', (flowable.tocLevel, text, self.page, key))

doc = ReportDoc(str(OUT), pagesize=A4, leftMargin=LEFT, rightMargin=RIGHT, topMargin=TOP, bottomMargin=BOTTOM, title='Лабораторная работа № 1. Электронный аналог машины «Энигма»', author='Атаев К. А.')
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
