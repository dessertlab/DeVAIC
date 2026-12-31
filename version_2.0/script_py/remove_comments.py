import re
import sys

# Strings come first: a '#' or a quote inside of a string starts neither a comment nor a docstring
TOKEN = re.compile(r'''(?:\b[rRuUbB]{1,2})?("{3}|'{3})(?:\\.|[^\\])*?\1|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|#[^\n]*|\\.''', re.S)

def is_docstring(before, after):
    # A triple quoted string is a docstring (or code that was commented out) if it is a whole statement
    return (before.rstrip(' \t')[-1:] in ('', '\n') and after.lstrip(' \t')[:1] in ('', '\n', '#')
            and before.rstrip()[-1:] not in tuple('=([{,+%\\'))

def remove_comments(code):
    clean, end = '', 0
    for m in TOKEN.finditer(code):
        clean += code[end:m.start()]
        end = m.end()
        if m.group(0)[0] != '#' and not (m.group(1) and is_docstring(clean, code[end:end + 200])):
            clean += m.group(0)
    return clean + code[end:]

def remove_comments_multi(snippet):
    # A snippet on one line: its line ends are written as \n (also a \n inside of a string is taken for one)
    code = snippet.replace('\\n', '\n')
    # If it comes from a JSON file, all of its double quotes are written as \", apart from the one that closes it
    body, end = re.fullmatch(r'(.*?)((?:(?<!\\)",?\s*)?)', code, re.S).groups()
    if '\\"' in body and '"' not in body.replace('\\"', ''):
        clean = remove_comments(body.replace('\\"', '"')).replace('"', '\\"') + end
    else:
        clean = remove_comments(code)
    clean = clean.replace('\n', '\\n')
    # A snippet that was only a comment keeps its line, or the numbers of the next ones would change
    return clean if clean.strip() or not snippet.strip() else '\\n'

if __name__ == '__main__':
    path = sys.argv[1]
    # Without the mark that some editors put at the start; the bytes that are not UTF-8 stay as they are
    with open(path, encoding='utf-8-sig', errors='surrogateescape') as f:
        code = f.read()
    if '--multi' in sys.argv[2:]:
        code = '\n'.join(remove_comments_multi(x) for x in code.split('\n'))
    else:
        code = remove_comments(code)
    with open(path, 'w', encoding='utf-8', errors='surrogateescape') as f:
        f.write(code)
