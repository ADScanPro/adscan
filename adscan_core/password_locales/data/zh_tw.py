"""Traditional Chinese (Taiwan) password and naming habits. Data only.

Sources (zh-TW readiness spec, 2026-11-18, § Sources): the ROC calendar
(2026 is ROC 115); Zhuyin keyboard passwords (``ji32k7au4a83`` for 我的密碼,
HIBP counts); the NordPass 2024 and 2026 Taiwan lists; the mobile (``09`` +
8 digits) and national ID (a letter, 1 or 2, 8 digits) formats; Taiwan's three
romanizations of personal names.
"""

from __future__ import annotations

from adscan_core.password_locales.data.licensed.catalog import (
    PWDB_ZH_MANDARIN,
    PWDB_ZH_CANTONESE,
    JEANPHORN_CHINESE_WEAK,
)
from adscan_core.password_locales.model import (
    CalendarEra,
    CrackMask,
    DetectionSignals,
    KeyboardLayout,
    LocalePack,
    NameRomanization,
)

# Zhuyin (Bopomofo) on the standard Dachen layout, the default of every
# Traditional Chinese Windows and macOS install. One key per symbol; the tone
# mark is typed after the syllable and the first tone is committed with space.
_ZHUYIN_DACHEN = {
    "ㄅ": "1", "ㄉ": "2", "ㄓ": "5", "ㄚ": "8", "ㄞ": "9", "ㄢ": "0", "ㄦ": "-",
    "ㄆ": "q", "ㄊ": "w", "ㄍ": "e", "ㄐ": "r", "ㄔ": "t", "ㄗ": "y", "ㄧ": "u",
    "ㄛ": "i", "ㄟ": "o", "ㄣ": "p",
    "ㄇ": "a", "ㄋ": "s", "ㄎ": "d", "ㄑ": "f", "ㄕ": "g", "ㄘ": "h", "ㄨ": "j",
    "ㄜ": "k", "ㄠ": "l", "ㄤ": ";",
    "ㄈ": "z", "ㄌ": "x", "ㄏ": "c", "ㄒ": "v", "ㄖ": "b", "ㄙ": "n", "ㄩ": "m",
    "ㄝ": ",", "ㄡ": ".", "ㄥ": "/",
}

_ZHUYIN_TONES = {
    "ˊ": "6",  # second tone
    "ˇ": "3",  # third tone
    "ˋ": "4",  # fourth tone
    "˙": "7",  # neutral tone
}

# Curated phrases in Bopomofo, tone mark last. The keystrokes are derived by
# the engine, never written by hand. The first three are the documented forms
# (ji32k7au4a83, au4a83, ji394su3).
_ZHUYIN_PHRASES = (
    ("我的密碼", "ㄨㄛˇ ㄉㄜ˙ ㄇㄧˋ ㄇㄚˇ"),
    ("密碼", "ㄇㄧˋ ㄇㄚˇ"),
    ("我愛你", "ㄨㄛˇ ㄞˋ ㄋㄧˇ"),
    ("台灣", "ㄊㄞˊ ㄨㄢ"),
    ("台北", "ㄊㄞˊ ㄅㄟˇ"),
    ("你好", "ㄋㄧˇ ㄏㄠˇ"),
    ("管理員", "ㄍㄨㄢˇ ㄌㄧˇ ㄩㄢˊ"),
    ("帳號", "ㄓㄤˋ ㄏㄠˋ"),
    ("公司", "ㄍㄨㄥ ㄙ"),
    ("資訊", "ㄗ ㄒㄩㄣˋ"),
    ("系統", "ㄒㄧˋ ㄊㄨㄥˇ"),
    ("電腦", "ㄉㄧㄢˋ ㄋㄠˇ"),
    ("測試", "ㄘㄜˋ ㄕˋ"),
    ("歡迎", "ㄏㄨㄢ ㄧㄥˊ"),
    ("平安", "ㄆㄧㄥˊ ㄢ"),
    ("中華民國", "ㄓㄨㄥ ㄏㄨㄚˊ ㄇㄧㄣˊ ㄍㄨㄛˊ"),
    ("寶貝", "ㄅㄠˇ ㄅㄟˋ"),
    ("老婆", "ㄌㄠˇ ㄆㄛˊ"),
    ("老公", "ㄌㄠˇ ㄍㄨㄥ"),
    ("一二三", "ㄧ ㄦˋ ㄙㄢ"),
)

# Characters whose form differs between Traditional and Simplified Chinese,
# from high-frequency words in AD data (organisation, department, IT and
# account words, and the most common Taiwanese surnames). Index-aligned.
TRADITIONAL_MARKERS = (
    "灣國學會員區資訊號碼帳長門開關發體華業東電腦處務經興實職設計劃備網際統"
    "據庫錄營運樓這個們來時為後與說對應當從還進過達讓傳專屬層歷價優總線組級"
    "給練習書畫車軍輪陳張劉黃鄭謝葉楊吳許蘇莊呂蕭羅鍾賴顏鄧馮盧"
)
SIMPLIFIED_MARKERS = (
    "湾国学会员区资讯号码账长门开关发体华业东电脑处务经兴实职设计划备网际统"
    "据库录营运楼这个们来时为后与说对应当从还进过达让传专属层历价优总线组级"
    "给练习书画车军轮陈张刘黄郑谢叶杨吴许苏庄吕萧罗钟赖颜邓冯卢"
)

# Readings (Hanyu Pinyin, toneless, ``v`` for ``ü``). A small table: the most
# common Taiwanese surnames and the characters most used in given names. A name
# with a character outside it is not romanized at all, rather than guessed.
_COMPOUND_SURNAMES = {
    "歐陽": ("ou", "yang"),
    "欧阳": ("ou", "yang"),
    "司馬": ("si", "ma"),
    "司徒": ("si", "tu"),
    "諸葛": ("zhu", "ge"),
    "上官": ("shang", "guan"),
    "東方": ("dong", "fang"),
    "張簡": ("zhang", "jian"),
    "范姜": ("fan", "jiang"),
}

_SURNAMES = {
    "陳": "chen", "陈": "chen", "林": "lin", "黃": "huang", "黄": "huang",
    "張": "zhang", "张": "zhang", "李": "li", "王": "wang", "吳": "wu", "吴": "wu",
    "劉": "liu", "刘": "liu", "蔡": "cai", "楊": "yang", "杨": "yang",
    "許": "xu", "许": "xu", "鄭": "zheng", "郑": "zheng", "謝": "xie", "谢": "xie",
    "郭": "guo", "洪": "hong", "邱": "qiu", "曾": "zeng", "廖": "liao",
    "賴": "lai", "赖": "lai", "周": "zhou", "徐": "xu", "蘇": "su", "苏": "su",
    "葉": "ye", "叶": "ye", "莊": "zhuang", "庄": "zhuang", "呂": "lv", "吕": "lv",
    "江": "jiang", "何": "he", "蕭": "xiao", "萧": "xiao", "羅": "luo", "罗": "luo",
    "高": "gao", "潘": "pan", "簡": "jian", "朱": "zhu", "鍾": "zhong",
    "鐘": "zhong", "钟": "zhong", "彭": "peng", "游": "you", "詹": "zhan",
    "胡": "hu", "施": "shi", "沈": "shen", "余": "yu", "盧": "lu", "卢": "lu",
    "梁": "liang", "趙": "zhao", "赵": "zhao", "顏": "yan", "颜": "yan", "柯": "ke",
    "翁": "weng", "魏": "wei", "孫": "sun", "孙": "sun", "戴": "dai", "范": "fan",
    "方": "fang", "宋": "song", "鄧": "deng", "邓": "deng", "杜": "du", "傅": "fu",
    "侯": "hou", "曹": "cao", "薛": "xue", "丁": "ding", "卓": "zhuo", "馬": "ma",
    "马": "ma", "阮": "ruan", "董": "dong", "唐": "tang", "溫": "wen", "温": "wen",
    "藍": "lan", "蓝": "lan", "蔣": "jiang", "蒋": "jiang", "石": "shi", "古": "gu",
    "紀": "ji", "纪": "ji", "姚": "yao", "連": "lian", "连": "lian", "馮": "feng",
    "冯": "feng", "歐": "ou", "欧": "ou", "程": "cheng", "湯": "tang", "汤": "tang",
    "田": "tian", "康": "kang", "姜": "jiang", "汪": "wang", "白": "bai",
    "鄒": "zou", "邹": "zou", "尤": "you", "巫": "wu", "黎": "li", "涂": "tu",
    "凃": "tu", "龔": "gong", "龚": "gong", "嚴": "yan", "严": "yan", "韓": "han",
    "韩": "han", "袁": "yuan", "金": "jin", "童": "tong", "陸": "lu", "陆": "lu",
    "夏": "xia", "柳": "liu", "邵": "shao", "錢": "qian", "钱": "qian", "伍": "wu",
    "倪": "ni", "孔": "kong", "秦": "qin", "任": "ren", "毛": "mao", "熊": "xiong",
    "葛": "ge", "于": "yu", "雷": "lei", "譚": "tan", "谭": "tan", "史": "shi",
    "陶": "tao", "賀": "he", "贺": "he", "段": "duan", "武": "wu", "郝": "hao",
}

# Passport spellings no romanization system predicts.
_SURNAME_EXTRA_SPELLINGS = {
    "李": ("lee",),
    "黃": ("hwang",),
    "黄": ("hwang",),
    "呂": ("lu",),
    "吕": ("lu",),
}

_GIVEN_NAME_CHARACTERS = {
    "志": "zhi", "明": "ming", "宏": "hong", "偉": "wei", "伟": "wei", "俊": "jun",
    "文": "wen", "華": "hua", "华": "hua", "建": "jian", "家": "jia", "嘉": "jia",
    "欣": "xin", "怡": "yi", "婷": "ting", "雅": "ya", "淑": "shu", "美": "mei",
    "惠": "hui", "玲": "ling", "芳": "fang", "慧": "hui", "君": "jun", "瑋": "wei",
    "豪": "hao", "傑": "jie", "杰": "jie", "翔": "xiang", "宇": "yu", "哲": "zhe",
    "安": "an", "柏": "bo", "承": "cheng", "晴": "qing", "佳": "jia", "宜": "yi",
    "庭": "ting", "筱": "xiao", "涵": "han", "彥": "yan", "廷": "ting", "冠": "guan",
    "宗": "zong", "祥": "xiang", "成": "cheng", "國": "guo", "国": "guo",
    "中": "zhong", "正": "zheng", "信": "xin", "仁": "ren", "義": "yi", "义": "yi",
    "德": "de", "民": "min", "興": "xing", "兴": "xing", "榮": "rong", "荣": "rong",
    "振": "zhen", "龍": "long", "龙": "long", "輝": "hui", "辉": "hui",
    "光": "guang", "春": "chun", "秀": "xiu", "英": "ying", "珍": "zhen",
    "麗": "li", "丽": "li", "鳳": "feng", "凤": "feng", "月": "yue", "蘭": "lan",
    "兰": "lan", "金": "jin", "玉": "yu", "小": "xiao", "大": "da", "心": "xin",
    "思": "si", "子": "zi", "詩": "shi", "書": "shu", "晨": "chen", "恩": "en",
    "瑜": "yu", "琪": "qi", "萱": "xuan", "妤": "yu", "婕": "jie", "潔": "jie",
    "穎": "ying", "颖": "ying", "毅": "yi", "凱": "kai", "翰": "han", "維": "wei",
    "軒": "xuan", "銘": "ming", "崇": "chong", "達": "da", "東": "dong",
    "益": "yi", "昌": "chang", "坤": "kun", "雄": "xiong", "松": "song",
    "山": "shan", "清": "qing", "良": "liang", "平": "ping", "和": "he",
    "永": "yong", "新": "xin", "立": "li", "豐": "feng", "欽": "qin", "耀": "yao",
    "鈞": "jun", "威": "wei", "皓": "hao", "睿": "rui", "瑞": "rui", "品": "pin",
    "亭": "ting", "如": "ru", "珊": "shan", "婉": "wan", "蓉": "rong",
    "靜": "jing", "静": "jing", "琳": "lin", "依": "yi", "雯": "wen", "萍": "ping",
    "敏": "min", "青": "qing", "宛": "wan", "柔": "rou", "采": "cai", "姿": "zi",
    "瑩": "ying", "盈": "ying", "彤": "tong", "昕": "xin", "宥": "you",
    "辰": "chen", "浩": "hao", "澤": "ze", "宸": "chen", "祐": "you", "允": "yun",
    "仲": "zhong", "世": "shi", "秋": "qiu", "淳": "chun", "智": "zhi", "育": "yu",
    "勝": "sheng", "富": "fu", "貴": "gui", "福": "fu", "源": "yuan", "泰": "tai",
    "慶": "qing", "樺": "hua", "雲": "yun", "霖": "lin", "鴻": "hong",
    "鵬": "peng", "傳": "chuan", "聖": "sheng", "賢": "xian", "群": "qun",
    "峰": "feng", "翊": "yi", "綺": "qi", "薇": "wei", "茹": "ru", "芸": "yun",
    "琦": "qi", "筠": "yun", "伶": "ling", "芬": "fen", "娟": "juan", "貞": "zhen",
    "琴": "qin", "嬌": "jiao", "梅": "mei", "桂": "gui", "碧": "bi", "香": "xiang",
    "雪": "xue", "燕": "yan", "紅": "hong", "霞": "xia", "洋": "yang",
    "海": "hai", "宣": "xuan", "涛": "tao", "濤": "tao", "军": "jun", "軍": "jun",
    "强": "qiang", "強": "qiang", "磊": "lei", "勇": "yong", "斌": "bin",
    "波": "bo", "刚": "gang", "剛": "gang",
}

PACK = LocalePack(
    code="zh-tw",
    label="Traditional Chinese (Taiwan)",
    summary=(
        "ROC calendar years (2026 is 115), passwords typed on a Zhuyin keyboard "
        "and common Taiwanese words."
    ),
    # Place names in the romanization Taiwan uses for them.
    seed_words=(
        "taiwan",
        "formosa",
        "taipei",
        "newtaipei",
        "kaohsiung",
        "taichung",
        "tainan",
        "taoyuan",
        "hsinchu",
        "keelung",
        "chiayi",
        "yilan",
        "hualien",
        "taitung",
        "pingtung",
        "changhua",
        "miaoli",
        "nantou",
        "yunlin",
        "penghu",
        "kinmen",
    ),
    # Taiwan-specific shapes from the published frequency lists; generic
    # entries such as 123456 are in every breach corpus ADscan ships already.
    literal_passwords=(
        "a88888888a",
        "zxcv0000",
        "a123456",
        "a1234567",
        "aa123456",
        "888888",
        "88888888",
        "5201314",
        "1qaz2wsx",
        "qwerty123",
        "abcd1234",
    ),
    calendar_eras=(CalendarEra(label="ROC (Minguo) calendar", offset=1911, min_year=10),),
    keyboard_layouts=(
        KeyboardLayout(
            name="Zhuyin (Dachen)",
            keymap=_ZHUYIN_DACHEN,
            mark_keys=_ZHUYIN_TONES,
            unmarked_terminator=" ",
            phrases=_ZHUYIN_PHRASES,
        ),
    ),
    crack_masks=(
        CrackMask(label="mobile number", mask="09?d?d?d?d?d?d?d?d", keyspace=10**8),
        CrackMask(
            label="national ID number",
            mask="?u?1?d?d?d?d?d?d?d?d",
            keyspace=26 * 2 * 10**8,
            charsets=("12",),
        ),
        CrackMask(label="ROC birth date (YYYMMDD)", mask="?d?d?d?d?d?d?d", keyspace=10**7),
    ),
    romanization=NameRomanization(
        segmentation="characters",
        name_order="surname_first",
        systems=("wade_giles", "hanyu", "tongyong"),
        surname_readings=_SURNAMES,
        compound_surnames=_COMPOUND_SURNAMES,
        given_readings=_GIVEN_NAME_CHARACTERS,
        surname_extra_spellings=_SURNAME_EXTRA_SPELLINGS,
    ),
    detection=DetectionSignals(
        domain_suffixes=("tw",),
        script_markers=TRADITIONAL_MARKERS,
        counter_markers=SIMPLIFIED_MARKERS,
        # Hiragana and katakana: Japanese text shares many Han characters.
        counter_ranges=(("\u3040", "\u30ff"),),
        min_markers=3,
    ),
    licensed_lists=(PWDB_ZH_MANDARIN, PWDB_ZH_CANTONESE, JEANPHORN_CHINESE_WEAK),
)
