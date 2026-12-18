# -*- coding: utf-8 -*-
"""数据库建表与演示数据初始化。"""
import os
import sqlite3
from datetime import datetime, timedelta

from werkzeug.security import generate_password_hash

import pricing

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "waimai.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    phone         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    created_at    TEXT NOT NULL
);

-- 服务端会话表：Cookie 中只保存随机令牌，退出登录后删除对应会话即可让旧 Cookie 失效
CREATE TABLE IF NOT EXISTS user_sessions (
    token      TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);

-- 宿舍楼：校园平面坐标（单位：米），用于计算商家到宿舍的配送距离
CREATE TABLE IF NOT EXISTS dorm_buildings (
    id    INTEGER PRIMARY KEY AUTOINCREMENT,
    code  TEXT NOT NULL UNIQUE,
    name  TEXT NOT NULL UNIQUE,
    zone     TEXT NOT NULL DEFAULT '',
    district TEXT NOT NULL DEFAULT '云城区',
    pos_x    INTEGER NOT NULL,
    pos_y    INTEGER NOT NULL
);

-- 收货地址：只允许填写在册宿舍楼 + 宿舍号，由系统统一配送到宿舍门口
CREATE TABLE IF NOT EXISTS addresses (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    contact_name TEXT NOT NULL,
    phone        TEXT NOT NULL,
    building_id  INTEGER NOT NULL REFERENCES dorm_buildings(id),
    room         TEXT NOT NULL,
    is_default   INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_addresses_user ON addresses(user_id);

CREATE TABLE IF NOT EXISTS stores (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL,
    category            TEXT NOT NULL,
    district            TEXT NOT NULL DEFAULT '云城区',
    rating              REAL NOT NULL DEFAULT 4.5,
    monthly_sales       INTEGER NOT NULL DEFAULT 0,
    min_order_cents     INTEGER NOT NULL DEFAULT 1500,
    delivery_fee_cents  INTEGER NOT NULL DEFAULT 200,   -- 起步配送费（200 米内）
    delivery_time       INTEGER NOT NULL DEFAULT 30,
    pos_x               INTEGER NOT NULL DEFAULT 500,   -- 商家在校园平面上的坐标（米）
    pos_y               INTEGER NOT NULL DEFAULT 500,
    tags                TEXT NOT NULL DEFAULT '',
    notice              TEXT NOT NULL DEFAULT '',
    icon                TEXT NOT NULL DEFAULT '🍽️'
);

-- 骑手排班：是否在岗直接参与动态配送费的运力附加计算
CREATE TABLE IF NOT EXISTS riders (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL UNIQUE,
    phone      TEXT NOT NULL,
    is_on_duty INTEGER NOT NULL DEFAULT 1 CHECK (is_on_duty IN (0, 1)),
    updated_at TEXT NOT NULL
);

-- 每日天气：由管理员在后台“配送调度”中设置，决定天气附加费
CREATE TABLE IF NOT EXISTS weather_days (
    day             TEXT PRIMARY KEY,
    state           TEXT NOT NULL,
    label           TEXT NOT NULL,
    surcharge_cents INTEGER NOT NULL CHECK (surcharge_cents >= 0),
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dishes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    store_id        INTEGER NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    category        TEXT NOT NULL DEFAULT '招牌热销',
    description     TEXT NOT NULL DEFAULT '',
    price_cents     INTEGER NOT NULL CHECK (price_cents > 0),
    stock           INTEGER NOT NULL DEFAULT 0 CHECK (stock >= 0),
    monthly_sales   INTEGER NOT NULL DEFAULT 0,
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    icon            TEXT NOT NULL DEFAULT '🍽️'
);
CREATE INDEX IF NOT EXISTS idx_dishes_store ON dishes(store_id);

CREATE TABLE IF NOT EXISTS cart_items (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    dish_id   INTEGER NOT NULL REFERENCES dishes(id) ON DELETE CASCADE,
    quantity  INTEGER NOT NULL CHECK (quantity >= 1 AND quantity <= 99),
    UNIQUE (user_id, dish_id)
);

CREATE TABLE IF NOT EXISTS orders (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    order_no             TEXT NOT NULL UNIQUE,
    user_id              INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    store_id             INTEGER NOT NULL REFERENCES stores(id),
    contact_name         TEXT NOT NULL,
    contact_phone        TEXT NOT NULL,
    address_detail       TEXT NOT NULL,
    remark               TEXT NOT NULL DEFAULT '',
    items_amount_cents   INTEGER NOT NULL CHECK (items_amount_cents >= 0),
    delivery_fee_cents   INTEGER NOT NULL CHECK (delivery_fee_cents >= 0),
    total_cents          INTEGER NOT NULL CHECK (total_cents >= 0),
    status               TEXT NOT NULL DEFAULT 'PENDING_PAY'
                         CHECK (status IN ('PENDING_PAY', 'PAID', 'ACCEPTED', 'DELIVERING', 'COMPLETED', 'CANCELLED')),
    idem_key             TEXT NOT NULL,
    reviewed             INTEGER NOT NULL DEFAULT 0 CHECK (reviewed IN (0, 1)),
    distance_m           INTEGER NOT NULL DEFAULT 0 CHECK (distance_m >= 0),
    fee_detail           TEXT NOT NULL DEFAULT '',   -- 下单时配送费构成快照
    wish_post_id         INTEGER REFERENCES wish_posts(id),  -- 关联的“想吃帖”（可为空）
    created_at           TEXT NOT NULL,
    paid_at              TEXT,
    updated_at           TEXT NOT NULL,
    UNIQUE (user_id, idem_key)
);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);

CREATE TABLE IF NOT EXISTS order_items (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id         INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    dish_id          INTEGER NOT NULL,
    dish_name        TEXT NOT NULL,
    unit_price_cents INTEGER NOT NULL CHECK (unit_price_cents >= 0),
    quantity         INTEGER NOT NULL CHECK (quantity >= 1)
);
CREATE INDEX IF NOT EXISTS idx_order_items_order ON order_items(order_id);

CREATE TABLE IF NOT EXISTS reviews (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id   INTEGER NOT NULL UNIQUE REFERENCES orders(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    store_id   INTEGER NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    rating     INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
    content    TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reviews_store ON reviews(store_id, id DESC);

CREATE TABLE IF NOT EXISTS security_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT NOT NULL DEFAULT '-',
    ip         TEXT NOT NULL DEFAULT '-',
    event      TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_security_events_time ON security_events(created_at);
CREATE INDEX IF NOT EXISTS idx_security_events_lookup ON security_events(event, username, ip, created_at);

-- 想吃帖：用户发布想吃的菜品与口味，按城市行政区归属
CREATE TABLE IF NOT EXISTS wish_posts (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id              INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    district             TEXT NOT NULL,
    dish_name            TEXT NOT NULL,
    dish_key             TEXT NOT NULL,
    flavor               TEXT NOT NULL DEFAULT '',
    expected_store       TEXT NOT NULL DEFAULT '',
    budget_cents         INTEGER NOT NULL DEFAULT 0 CHECK (budget_cents >= 0),
    detail               TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL DEFAULT 'OPEN'
                         CHECK (status IN ('OPEN', 'REPLIED', 'COLLECTED', 'CLOSED')),
    post_date            TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    expires_at           TEXT NOT NULL,
    reopen_count         INTEGER NOT NULL DEFAULT 0 CHECK (reopen_count >= 0),
    collected_at         TEXT,
    collected_store_id   INTEGER REFERENCES stores(id),
    collected_dish_id    INTEGER REFERENCES dishes(id),
    collected_order_id   INTEGER REFERENCES orders(id),
    closed_at            TEXT
);
CREATE INDEX IF NOT EXISTS idx_wish_posts_district ON wish_posts(district, status, id DESC);
-- 同一用户同一天、同一地区、同一道菜只能发布一次
CREATE UNIQUE INDEX IF NOT EXISTS idx_wish_daily_unique ON wish_posts(user_id, district, dish_key, post_date);

-- 想吃帖投票：赞同 +1 / 反对 -1，一人一帖一票
CREATE TABLE IF NOT EXISTS wish_votes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id    INTEGER NOT NULL REFERENCES wish_posts(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    value      INTEGER NOT NULL CHECK (value IN (1, -1)),
    created_at TEXT NOT NULL,
    UNIQUE (post_id, user_id)
);

-- 想吃帖留言：普通留言 / 商家上新回应（必须关联自家上架菜品）
CREATE TABLE IF NOT EXISTS wish_comments (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id    INTEGER NOT NULL REFERENCES wish_posts(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'merchant', 'system')),
    kind       TEXT NOT NULL DEFAULT 'COMMENT' CHECK (kind IN ('COMMENT', 'NEW_DISH', 'SYSTEM')),
    store_id   INTEGER REFERENCES stores(id),
    dish_id    INTEGER REFERENCES dishes(id),
    content    TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wish_comments_post ON wish_comments(post_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_wish_new_dish_unique ON wish_comments(post_id, store_id, dish_id) WHERE kind = 'NEW_DISH';

-- 收录记录：帖子被满足收录与打回重开的历史留痕
CREATE TABLE IF NOT EXISTS wish_resolutions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id     INTEGER NOT NULL REFERENCES wish_posts(id) ON DELETE CASCADE,
    order_id    INTEGER NOT NULL REFERENCES orders(id),
    store_id    INTEGER NOT NULL REFERENCES stores(id),
    dish_id     INTEGER REFERENCES dishes(id),
    resolved_at TEXT NOT NULL,
    revoked_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_wish_resolutions_post ON wish_resolutions(post_id, id DESC);
"""

STORES = [
    {
        "name": "满座黄焖鸡米饭", "category": "快餐简餐", "rating": 4.8, "monthly_sales": 3210,
        "min_order_cents": 1500, "delivery_fee_cents": 200, "delivery_time": 30, "pos": (480, 500),
        "tags": "热销榜第1名,现炒现做,出餐快", "icon": "🍗",
        "notice": "食材每日新鲜采购，现点现焖，出餐快，欢迎监督。",
        "dishes": [
            ("招牌黄焖鸡米饭（小份）", "招牌热销", "鸡腿肉 + 香菇 + 青椒，酱汁拌饭一绝", 1880, 30, 980, "🍚"),
            ("黄焖鸡米饭（大份）", "招牌热销", "大份鸡腿肉，加量不加价", 2480, 25, 610, "🍲"),
            ("黄焖排骨饭", "招牌热销", "精选肋排，软烂脱骨", 2680, 20, 420, "🍖"),
            ("金针菇加料", "加料小食", "一份金针菇，吸满汤汁", 300, 100, 350, "🍄"),
            ("卤蛋", "加料小食", "老卤入味，每单限一份", 200, 100, 520, "🥚"),
            ("冰镇酸梅汤", "解辣饮品", "解辣解腻，冰镇更爽口", 400, 80, 470, "🥤"),
        ],
    },
    {
        "name": "青柠茶饮铺", "category": "饮品甜品", "rating": 4.7, "monthly_sales": 5880,
        "min_order_cents": 1200, "delivery_fee_cents": 150, "delivery_time": 25, "pos": (520, 478),
        "tags": "人气榜第2名,月销过千,鲜果现切", "icon": "🧋",
        "notice": "鲜果现切，茶底每 4 小时更换一次，默认少冰半糖。",
        "dishes": [
            ("冰鲜柠檬水", "清爽果茶", "整颗柠檬手捣，清爽解腻", 400, 120, 1800, "🍋"),
            ("珍珠奶茶", "醇香奶茶", "黑糖珍珠现煮，奶香浓郁", 700, 90, 1230, "🧋"),
            ("满杯百香果", "清爽果茶", "两颗百香果，酸甜带籽", 600, 80, 760, "🍹"),
            ("杨枝甘露", "醇香奶茶", "台农芒果 + 红西柚粒 + 椰浆", 900, 60, 880, "🥭"),
            ("多肉葡萄", "清爽果茶", "去皮葡萄果肉，配茉莉绿茶", 800, 70, 640, "🍇"),
            ("香草圣代", "甜品小食", "香草冰淇淋配脆皮蛋筒", 400, 100, 520, "🍦"),
        ],
    },
    {
        "name": "脆皮汉堡工坊", "category": "汉堡披萨", "rating": 4.5, "monthly_sales": 4120,
        "min_order_cents": 2000, "delivery_fee_cents": 300, "delivery_time": 35, "pos": (530, 520),
        "tags": "回头客多,现炸现做,分量足", "icon": "🍔",
        "notice": "下单后现炸，保证酥脆口感，请尽快食用。",
        "dishes": [
            ("香辣鸡腿堡", "经典汉堡", "整块鸡腿排，香辣酥脆", 1200, 80, 1020, "🍔"),
            ("劲脆鸡腿堡", "经典汉堡", "外皮咔滋脆，生菜番茄沙拉", 1300, 80, 860, "🍔"),
            ("老北京鸡肉卷", "经典汉堡", "薄饼卷鸡柳，甜面酱 + 黄瓜条", 1100, 70, 640, "🌯"),
            ("蜜汁手扒鸡", "招牌整鸡", "整只嫩鸡，蜜汁刷面", 2800, 25, 310, "🍗"),
            ("上校鸡块（5块）", "现炸小食", "外酥里嫩，配番茄酱", 990, 90, 720, "🍗"),
            ("黄金薯条（大份）", "现炸小食", "粗切薯条，外脆内绵", 800, 100, 910, "🍟"),
            ("冰镇可乐（中杯）", "解腻饮品", "冰镇碳酸饮料", 500, 150, 1100, "🥤"),
        ],
    },
    {
        "name": "老街麻辣烫", "category": "快餐简餐", "rating": 4.6, "monthly_sales": 2680,
        "min_order_cents": 1800, "delivery_fee_cents": 250, "delivery_time": 35, "pos": (462, 545),
        "tags": "回头客多,食材新鲜,汤底可选", "icon": "🍲",
        "notice": "荤素同价，汤底可选麻辣、番茄、骨汤，默认微辣。",
        "dishes": [
            ("荤素自选麻辣烫", "招牌汤底", "20 余种荤素食材任选，默认微辣", 2200, 50, 880, "🍲"),
            ("番茄肥牛麻辣烫", "招牌汤底", "番茄浓汤配肥牛卷，酸甜开胃", 2800, 35, 460, "🍅"),
            ("骨汤蔬菜麻辣烫", "招牌汤底", "筒骨熬汤，清爽不辣", 1900, 45, 390, "🥬"),
            ("红薯宽粉", "加料小食", "吸汁宽粉，一份管饱", 400, 120, 560, "🍜"),
            ("鱼豆腐（4块）", "加料小食", "弹嫩鱼豆腐", 500, 100, 430, "🍢"),
            ("冰峰汽水", "解辣饮品", "经典橙味汽水", 400, 100, 380, "🥤"),
        ],
    },
    {
        "name": "陇上牛肉面", "category": "面食", "rating": 4.4, "monthly_sales": 1890,
        "min_order_cents": 1500, "delivery_fee_cents": 200, "delivery_time": 30, "pos": (540, 470),
        "tags": "出餐快,分量足,手工拉面", "icon": "🍜",
        "notice": "手工拉面，牛肉每日现卤，面汤分装不坨。",
        "dishes": [
            ("招牌牛肉拉面", "现拉拉面", "一清二白三红四绿，汤清面劲", 1500, 60, 720, "🍜"),
            ("红烧牛肉面", "现拉拉面", "大块红烧牛肉，浓香汤底", 1800, 45, 410, "🍜"),
            ("牛肉炒饭", "主食盖饭", "粒粒分明，配卤牛肉丁", 1600, 40, 330, "🍚"),
            ("酸辣粉", "主食盖饭", "红薯粉配酸辣汤，开胃过瘾", 1200, 50, 350, "🌶️"),
            ("凉拌黄瓜", "爽口小食", "现拍黄瓜，蒜香爽脆", 600, 80, 280, "🥒"),
            ("茶叶蛋", "爽口小食", "五香卤制，入味弹嫩", 200, 150, 490, "🥚"),
        ],
    },
    {
        "name": "稻香糖水铺", "category": "饮品甜品", "rating": 4.9, "monthly_sales": 980,
        "min_order_cents": 1500, "delivery_fee_cents": 300, "delivery_time": 30, "pos": (505, 452),
        "tags": "宝藏甜品,好评率高,每日现熬", "icon": "🍮",
        "notice": "广式糖水每日现熬，默认低糖，可备注加冰或加热。",
        "dishes": [
            ("芒果班戟", "现做甜品", "大块芒果肉 + 轻盈奶油", 1200, 35, 310, "🥞"),
            ("姜撞奶双皮奶", "每日现熬", "水牛奶现撞，姜香暖胃", 1000, 40, 260, "🍮"),
            ("杨枝甘露", "每日现熬", "芒果西柚西米，料足浓稠", 1400, 30, 290, "🥭"),
            ("陈皮红豆沙", "每日现熬", "十年陈皮，沙糯不腻", 800, 50, 240, "🥣"),
            ("芋圆烧仙草", "现做甜品", "手搓芋圆 + 仙草 + 红豆", 1200, 35, 330, "🍧"),
        ],
    },
]

# 城市行政区（“本地区 / 其他地区”按此划分）
DISTRICTS = ["云城区", "滨江区", "高新区", "东湖区"]

# 宿舍楼所属行政区（按楼栋顺序）
DORM_DISTRICTS = ["云城区", "云城区", "云城区", "滨江区", "滨江区", "高新区", "东湖区", "东湖区"]
# 商家所属行政区（按 STORES 顺序）
STORE_DISTRICTS = ["云城区", "云城区", "滨江区", "高新区", "东湖区", "云城区"]

# 宿舍楼：校园平面坐标（米），商业街位于 (500, 500) 附近，宿舍区向东北与西南展开
DORM_BUILDINGS = [
    ("D1", "1 号宿舍楼", "东区", 400, 430),
    ("D2", "2 号宿舍楼", "东区", 300, 320),
    ("D3", "3 号宿舍楼", "东区", 180, 380),
    ("D4", "4 号宿舍楼", "南区", 120, 620),
    ("D5", "5 号宿舍楼", "南区", 200, 900),
    ("D6", "6 号宿舍楼", "南区", 480, 1050),
    ("D7", "7 号宿舍楼", "西区", 780, 1000),
    ("D8", "8 号宿舍楼", "西区", 1000, 800),
]

# 骑手排班（演示数据：8 名骑手，默认全部在岗）
RIDERS = [
    ("骑手 01 · 王强", "13700000001"),
    ("骑手 02 · 李娜", "13700000002"),
    ("骑手 03 · 赵磊", "13700000003"),
    ("骑手 04 · 陈晨", "13700000004"),
    ("骑手 05 · 周洋", "13700000005"),
    ("骑手 06 · 吴桐", "13700000006"),
    ("骑手 07 · 郑宇", "13700000007"),
    ("骑手 08 · 孙悦", "13700000008"),
]

SEED_USERS = [
    ("xiaomei", "13800000001", "Waimai@2026", "user"),
    ("xiaoming", "13800000002", "Waimai@2026", "user"),
    ("xiaohong", "13800000003", "Waimai@2026", "user"),
    ("admin", "13900000000", "Admin@2026", "admin"),
]

# (下单用户, 商家序号, [(菜品序号, 数量)], 几天前, 评分, 评价内容)
SEED_REVIEWS = [
    ("xiaoming", 0, [(0, 1), (4, 1)], 6, 5, "黄焖鸡很入味，分量足，配送也快！"),
    ("xiaohong", 0, [(2, 1), (5, 1)], 4, 4, "味道不错，就是稍微有点辣，下次备注微辣。"),
    ("xiaomei", 1, [(0, 2), (2, 1)], 5, 5, "柠檬水清爽解腻，冰块给得很足。"),
    ("xiaoming", 2, [(0, 1), (5, 1), (6, 1)], 3, 4, "汉堡现做的，到手还是烫的，薯条稍微软了一点。"),
    ("xiaohong", 5, [(1, 1), (3, 1)], 2, 5, "双皮奶奶香很浓，甜度刚刚好！"),
    ("xiaomei", 3, [(1, 1), (3, 1)], 1, 5, "番茄汤底很浓郁，食材也新鲜。"),
]


def now_str(dt=None):
    return (dt or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")


def dish_key(name):
    """菜品归一化键：用于“同一用户一天同一地区同一道菜只能发布一次”的去重判断。"""
    import re
    import unicodedata
    text = unicodedata.normalize("NFKC", name or "").lower()
    return re.sub(r"[\s·、,，。.\-—_]+", "", text)


def connect(db_path=None):
    path = db_path or os.environ.get("WD_DB_PATH", DEFAULT_DB)
    conn = sqlite3.connect(path, isolation_level=None, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path=None, force=False):
    """建表并写入演示数据；表已初始化时直接返回。"""
    path = db_path or os.environ.get("WD_DB_PATH", DEFAULT_DB)
    if force and os.path.exists(path):
        os.remove(path)
    conn = connect(path)
    try:
        conn.executescript(SCHEMA)
        if conn.execute("SELECT COUNT(*) FROM stores").fetchone()[0] > 0:
            return
        _seed(conn)
    finally:
        conn.close()


def _seed(conn):
    user_ids = {}
    for username, phone, password, role in SEED_USERS:
        cur = conn.execute(
            "INSERT INTO users (username, phone, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
            (username, phone, generate_password_hash(password, method="scrypt"), role, now_str()),
        )
        user_ids[username] = cur.lastrowid

    # 宿舍楼（含所属城市行政区）
    dorm_ids = {}
    for idx, (code, name, zone, x, y) in enumerate(DORM_BUILDINGS):
        cur = conn.execute(
            "INSERT INTO dorm_buildings (code, name, zone, district, pos_x, pos_y) VALUES (?, ?, ?, ?, ?, ?)",
            (code, name, zone, DORM_DISTRICTS[idx], x, y),
        )
        dorm_ids[code] = cur.lastrowid

    # 骑手排班
    for rname, rphone in RIDERS:
        conn.execute(
            "INSERT INTO riders (name, phone, is_on_duty, updated_at) VALUES (?, ?, 1, ?)",
            (rname, rphone, now_str()),
        )

    # 今日天气默认“晴”
    today = datetime.now().strftime("%Y-%m-%d")
    conn.execute(
        "INSERT INTO weather_days (day, state, label, surcharge_cents, updated_at) VALUES (?, 'sunny', '晴', 0, ?)",
        (today, now_str()),
    )

    # 给演示用户各加一个默认宿舍地址（送到宿舍门口）
    demo_addresses = {
        "xiaomei": ("小美", "13800000001", "D3", "512"),
        "xiaoming": ("李明", "13800000002", "D4", "308"),
        "xiaohong": ("陈红", "13800000003", "D1", "216"),
        "admin": ("店长", "13900000000", "D1", "101"),
    }
    for username, (name, phone, code, room) in demo_addresses.items():
        conn.execute(
            "INSERT INTO addresses (user_id, contact_name, phone, building_id, room, is_default, created_at) "
            "VALUES (?, ?, ?, ?, ?, 1, ?)",
            (user_ids[username], name, phone, dorm_ids[code], room, now_str()),
        )

    store_ids = []
    dish_ids = {}
    for s in STORES:
        cur = conn.execute(
            "INSERT INTO stores (name, category, rating, monthly_sales, min_order_cents, delivery_fee_cents, "
            "delivery_time, pos_x, pos_y, tags, notice, icon) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (s["name"], s["category"], s["rating"], s["monthly_sales"], s["min_order_cents"],
             s["delivery_fee_cents"], s["delivery_time"], s["pos"][0], s["pos"][1], s["tags"], s["notice"], s["icon"]),
        )
        sid = cur.lastrowid
        store_ids.append(sid)
        for name, category, desc, price, stock, sales, icon in s["dishes"]:
            dcur = conn.execute(
                "INSERT INTO dishes (store_id, name, category, description, price_cents, stock, monthly_sales, is_active, icon) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (sid, name, category, desc, price, stock, sales, icon),
            )
            # 按商家内顺序保存菜品 id
            dish_ids.setdefault(sid, []).append(dcur.lastrowid)

    # 演示评价：各自对应一条已完成的历史订单
    review_order_ids = []
    for idx, (username, store_idx, items, days_ago, rating, content) in enumerate(SEED_REVIEWS):
        sid = store_ids[store_idx]
        store = conn.execute("SELECT * FROM stores WHERE id = ?", (sid,)).fetchone()
        address = conn.execute(
            "SELECT * FROM addresses WHERE user_id = ? ORDER BY id LIMIT 1", (user_ids[username],)
        ).fetchone()
        subtotal = 0
        lines = []
        for dish_idx, qty in items:
            dish = conn.execute("SELECT * FROM dishes WHERE id = ?", (dish_ids[sid][dish_idx],)).fetchone()
            subtotal += dish["price_cents"] * qty
            lines.append((dish["id"], dish["name"], dish["price_cents"], qty))
        created = now_str(datetime.now() - timedelta(days=days_ago, hours=2))
        paid = created
        building = conn.execute(
            "SELECT * FROM dorm_buildings WHERE id = ?", (address["building_id"],)
        ).fetchone()
        q = pricing.quote(store, building, pricing.DEFAULT_WEATHER, on_duty=len(RIDERS), load=0)
        total = subtotal + q["total_cents"]
        addr_text = "%s %s 室（送至宿舍门口）" % (building["name"], address["room"])
        order_no = "WM%s%04d" % (datetime.now().strftime("%Y%m%d"), idx + 1)
        cur = conn.execute(
            "INSERT INTO orders (order_no, user_id, store_id, contact_name, contact_phone, address_detail, remark, "
            "items_amount_cents, delivery_fee_cents, total_cents, status, idem_key, reviewed, distance_m, fee_detail, "
            "created_at, paid_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, 'COMPLETED', ?, 1, ?, ?, ?, ?, ?)",
            (order_no, user_ids[username], sid, address["contact_name"], address["phone"], addr_text,
             subtotal, q["total_cents"], total, "seed-review-%d" % idx, q["distance_m"], q["detail"],
             created, paid, created),
        )
        oid = cur.lastrowid
        review_order_ids.append(oid)
        for dish_id, dish_name, price, qty in lines:
            conn.execute(
                "INSERT INTO order_items (order_id, dish_id, dish_name, unit_price_cents, quantity) VALUES (?, ?, ?, ?, ?)",
                (oid, dish_id, dish_name, price, qty),
            )
        conn.execute(
            "INSERT INTO reviews (order_id, user_id, store_id, rating, content, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (oid, user_ids[username], sid, rating, content, created),
        )
    # 想吃榜演示数据（含赞同/反对、商家上新回应、已收录帖）
    now_dt = datetime.now()
    today = now_dt.strftime("%Y-%m-%d")

    def add_wish(user, district, dish, flavor, store_hint, budget, detail, status, minutes_ago, **extra):
        created_dt = now_dt - timedelta(minutes=minutes_ago)
        expires = (created_dt + timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        cur = conn.execute(
            "INSERT INTO wish_posts (user_id, district, dish_name, dish_key, flavor, expected_store, budget_cents, "
            "detail, status, post_date, created_at, updated_at, expires_at, reopen_count, collected_at, "
            "collected_store_id, collected_dish_id, collected_order_id, closed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
            (user_ids[user], district, dish, dish_key(dish), flavor, store_hint, budget, detail, status, today,
             now_str(created_dt), now_str(created_dt), expires, extra.get("collected_at"),
             extra.get("collected_store_id"), extra.get("collected_dish_id"), extra.get("collected_order_id"), None),
        )
        return cur.lastrowid

    def add_vote(post_id, user, value, minutes_ago):
        conn.execute(
            "INSERT INTO wish_votes (post_id, user_id, value, created_at) VALUES (?, ?, ?, ?)",
            (post_id, user_ids[user], value, now_str(now_dt - timedelta(minutes=minutes_ago))),
        )

    def add_comment(post_id, user, role, kind, content, minutes_ago, store_id=None, dish_id=None):
        conn.execute(
            "INSERT INTO wish_comments (post_id, user_id, role, kind, store_id, dish_id, content, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (post_id, user_ids[user], role, kind, store_id, dish_id, content,
             now_str(now_dt - timedelta(minutes=minutes_ago))),
        )

    p1 = add_wish("xiaoming", "云城区", "脆皮烤肠", "外焦里嫩，刷甜辣酱", "小吃街任意一家", 800,
                  "晚自习后特别想吃，最好能配一包辣椒面。", "OPEN", 180)
    add_vote(p1, "xiaomei", 1, 170)
    add_vote(p1, "xiaohong", 1, 160)
    add_comment(p1, "xiaomei", "user", "COMMENT", "我也想吃！最好再加个脆骨肠。", 150)

    p2 = add_wish("xiaomei", "云城区", "杨枝甘露", "少糖多椰浆", "青柠茶饮铺", 1500,
                  "夏天来一杯冰的最舒服，希望料足一点。", "REPLIED", 120)
    add_vote(p2, "xiaoming", 1, 110)
    add_vote(p2, "xiaohong", -1, 100)
    add_comment(p2, "admin", "merchant", "NEW_DISH",
                "已上新「杨枝甘露」，少糖多椰浆可备注，欢迎下单品尝！", 90,
                store_id=store_ids[1], dish_id=dish_ids[store_ids[1]][3])
    add_comment(p2, "xiaoming", "user", "COMMENT", "已下单，等收货后来说说感受。", 60)

    p3 = add_wish("xiaohong", "东湖区", "螺蛳粉", "加辣加腐竹", "", 1800,
                  "东湖区这边一直没人卖，求一家店上新。", "OPEN", 40)
    add_vote(p3, "xiaoming", 1, 35)
    add_vote(p3, "xiaomei", 1, 30)
    add_comment(p3, "xiaomei", "user", "COMMENT", "东湖区确实缺一家粉店。", 20)

    collected_dt = now_dt - timedelta(minutes=300)
    p4 = add_wish("xiaohong", "云城区", "双皮奶", "姜汁浓一点", "稻香糖水铺", 1200,
                  "想喝热乎的姜撞奶双皮奶。", "COLLECTED", 400,
                  collected_at=now_str(collected_dt), collected_store_id=store_ids[5],
                  collected_dish_id=dish_ids[store_ids[5]][1], collected_order_id=review_order_ids[4])
    add_vote(p4, "xiaoming", 1, 380)
    add_vote(p4, "xiaomei", 1, 370)
    add_comment(p4, "admin", "merchant", "NEW_DISH",
                "本店「姜撞奶双皮奶」已上架，欢迎下单！", 360,
                store_id=store_ids[5], dish_id=dish_ids[store_ids[5]][1])
    add_comment(p4, "xiaohong", "system", "SYSTEM", "贴主对关联订单表示满意，帖子已收录至收录板块。", 300)
    conn.execute(
        "INSERT INTO wish_resolutions (post_id, order_id, store_id, dish_id, resolved_at) VALUES (?, ?, ?, ?, ?)",
        (p4, review_order_ids[4], store_ids[5], dish_ids[store_ids[5]][1], now_str(collected_dt)),
    )

    conn.execute(
        "INSERT INTO security_events (username, ip, event, detail, created_at) VALUES (?, ?, ?, ?, ?)",
        ("system", "127.0.0.1", "system_init", "系统初始化：写入演示商家、菜品与评价数据", now_str()),
    )
