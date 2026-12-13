"""Punctuation shared by the Chinese and Japanese locales. Data only.

What a Chinese or Japanese input method types around a value: the full-width
comma, stop, enumeration comma, colon and the corner and lenticular brackets.
A secret is typed on an ASCII layout in practice, so these mark the sentence the
value sits in, never the value.
"""

from __future__ import annotations

#: Full-width punctuation that ends a value in running text.
VALUE_DELIMITERS = "，。、；：！？「」『』（）【】《》〈〉　"
#: Opening quotes and brackets stripped from the start of a value.
OPENING_DELIMITERS = "「『（【《〈　"
#: The whole CJK Symbols and Punctuation block ends a value.
PUNCTUATION_RANGES = (r"　-〿",)
COLON_MARKS = "："
EQUALS_MARKS = "＝"
