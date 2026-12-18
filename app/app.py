# -*- coding: utf-8 -*-
"""食域智算：多源约束下的智能定价与社区化需求匹配系统 —— 课程大作业演示系统（Flask + SQLite）。

业务特色：
1. 配送到册宿舍楼门口；
2. 配送费由 起步价 + 距离 + 当日天气 + 骑手运力 四部分动态计算，全部由服务端按数据库数据重算；
3. “想吃榜”社区化需求匹配：用户发布想吃帖、赞同/反对投票、留言，商家关联自家已上架菜品回应上新，
   满足“有关联订单 + 订单已完成 + 贴主满意”三条件后收录进收录板块，贴主可打回重开。

安全设计要点：
1. 所有 SQL 均使用参数化查询，杜绝 SQL 注入；
2. 密码使用 scrypt 加盐哈希存储，不保存明文；
3. 所有写操作强制校验 CSRF 令牌（表单字段或 X-CSRF-Token 请求头）；
4. 页面输出依赖 Jinja2 自动转义，前端脚本只用 textContent，配合严格 CSP；
5. 每次查询订单都带 user_id 条件，管理接口强制校验 admin 角色；
6. 金额与库存全部在服务端重算，事务 + 条件更新防超卖，幂等键防重复下单；
7. 订单状态机与想吃帖状态机只允许合法流转，登录失败限流防暴力破解；
8. 统一安全响应头、错误处理与安全事件日志。
"""
import hmac
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from functools import wraps

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

import db
import pricing

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------- 基础配置

CATEGORIES = ["全部", "快餐简餐", "饮品甜品", "汉堡披萨", "面食"]
STATUS_LABELS = {
    "PENDING_PAY": "待支付",
    "PAID": "待接单",
    "ACCEPTED": "备餐中",
    "DELIVERING": "配送中",
    "COMPLETED": "已完成",
    "CANCELLED": "已取消",
}
STATUS_CLASS = {
    "PENDING_PAY": "warn",
    "PAID": "info",
    "ACCEPTED": "info",
    "DELIVERING": "primary",
    "COMPLETED": "success",
    "CANCELLED": "muted",
}
WISH_EXPIRE_DAYS = 30
WISH_STATUS_LABELS = {
    "OPEN": "征集口味中",
    "REPLIED": "商家已回应",
    "COLLECTED": "已收录",
    "CLOSED": "已关闭",
}
WISH_STATUS_CLASS = {
    "OPEN": "info",
    "REPLIED": "primary",
    "COLLECTED": "success",
    "CLOSED": "muted",
}
EVENT_LABELS = {
    "system_init": "系统初始化",
    "csrf_blocked": "CSRF 拦截",
    "login_failed": "登录失败",
    "login_locked": "暴力破解锁定",
    "login_success": "登录成功",
    "logout": "退出登录",
    "register": "用户注册",
    "order_created": "创建订单",
    "order_paid": "订单支付",
    "order_cancelled": "取消订单",
    "order_confirmed": "确认收货",
    "review_added": "发表评价",
    "forbidden_access": "越权访问拦截",
    "admin_order_action": "后台订单操作",
    "admin_dish_update": "后台修改菜品",
    "admin_dish_toggle": "菜品上下架",
    "admin_weather_update": "后台调整天气",
    "admin_rider_toggle": "后台调整骑手",
    "wish_created": "发布想吃帖",
    "wish_vote": "想吃帖投票",
    "wish_comment": "想吃帖留言",
    "wish_collected": "想吃帖收录",
    "wish_dissatisfied": "贴主仍不满意",
    "wish_reopened": "想吃帖打回重开",
    "wish_new_dish": "商家回应上新",
    "wish_expired": "想吃帖到期关闭",
}
EVENT_CLASS = {
    "csrf_blocked": "danger", "login_failed": "warn", "login_locked": "danger",
    "forbidden_access": "danger", "admin_order_action": "info",
    "admin_dish_update": "info", "admin_dish_toggle": "info",
    "admin_weather_update": "info", "admin_rider_toggle": "info",
    "wish_created": "info", "wish_vote": "info", "wish_comment": "info",
    "wish_collected": "info", "wish_dissatisfied": "info", "wish_reopened": "info",
    "wish_new_dish": "info", "wish_expired": "info",
}
ADMIN_ACTIONS = {
    "accept": ("PAID", "ACCEPTED", "已接单，开始备餐"),
    "deliver": ("ACCEPTED", "DELIVERING", "已呼叫骑手，开始配送"),
    "complete": ("DELIVERING", "COMPLETED", "订单已完成"),
}
USERNAME_RE = re.compile(r"^[A-Za-z0-9_\u4e00-\u9fa5]{3,20}$")
PHONE_RE = re.compile(r"^1[3-9]\d{9}$")
IDEM_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
WEAK_PASSWORDS = {"12345678", "123456789", "password1", "abc12345", "qwerty123", "a1234567"}
ROOM_RE = re.compile(r"^[0-9A-Za-z-]{2,8}$")

LOGIN_MAX_FAILS = 5
LOGIN_WINDOW_MINUTES = 10


def _load_secret_key():
    """优先读取环境变量；否则在本地生成随机密钥文件（不进代码仓库）。"""
    env_key = os.environ.get("WD_SECRET_KEY")
    if env_key:
        return env_key
    path = os.path.join(BASE_DIR, ".secret_key")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            key = f.read().strip()
            if key:
                return key
    key = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as f:
        f.write(key)
    return key


app = Flask(__name__)
app.config.update(
    SECRET_KEY=_load_secret_key(),
    SESSION_COOKIE_NAME="campus_waimai_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("WD_HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    MAX_CONTENT_LENGTH=64 * 1024,   # 64KB，防止超大请求体耗尽资源
    JSON_AS_ASCII=False,
    TEMPLATES_AUTO_RELOAD=False,
)
app.json.ensure_ascii = False

db.init_db()


# ---------------------------------------------------------------- 数据库与工具

class BusinessError(Exception):
    """业务校验失败，消息可直接展示给用户。"""


def get_db():
    if "db" not in g:
        g.db = db.connect()
    return g.db


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@contextmanager
def transaction(conn):
    """显式写事务：BEGIN IMMEDIATE 获取写锁，异常回滚。"""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def now_str(dt=None):
    return (dt or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")


def fmt_price(cents):
    try:
        return "%.2f" % (int(cents) / 100.0)
    except (TypeError, ValueError):
        return "0.00"


def escape_like(text):
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def today_str(dt=None):
    return (dt or datetime.now()).strftime("%Y-%m-%d")


def get_weather(conn, day=None):
    """读取某日天气；未设置时按“晴”处理。"""
    day = day or today_str()
    row = conn.execute("SELECT * FROM weather_days WHERE day = ?", (day,)).fetchone()
    if row is None:
        return {"day": day, "state": "sunny", "label": "晴", "surcharge_cents": 0}
    return row


def rider_snapshot(conn):
    """返回 (在岗骑手数, 待配送订单数)。待配送 = 已支付但尚未送达的订单。"""
    on_duty = conn.execute("SELECT COUNT(*) AS c FROM riders WHERE is_on_duty = 1").fetchone()["c"]
    load = conn.execute(
        "SELECT COUNT(*) AS c FROM orders WHERE status IN ('PAID', 'ACCEPTED', 'DELIVERING')"
    ).fetchone()["c"]
    return on_duty, load


def default_address(conn, user_id):
    """当前用户默认地址（带宿舍楼名称与坐标），没有地址时返回 None。"""
    return conn.execute(
        "SELECT a.*, b.name AS building_name, b.code AS building_code, b.zone AS building_zone, "
        "b.district AS building_district, b.pos_x AS pos_x, b.pos_y AS pos_y "
        "FROM addresses a JOIN dorm_buildings b ON b.id = a.building_id "
        "WHERE a.user_id = ? ORDER BY a.is_default DESC, a.id DESC LIMIT 1", (user_id,)
    ).fetchone()


def address_text(building_name, room):
    return "%s %s 室（送至宿舍门口）" % (building_name, room)


def log_event(event, detail="", username=None, conn=None):
    """写入安全审计日志；detail 截断，避免日志被污染或撑爆。"""
    user = username
    if user is None:
        if getattr(g, "user", None) is not None:
            user = g.user["username"]
        else:
            user = "-"
    ip = (request.remote_addr or "-")[:45]
    detail = str(detail).replace("\r", " ").replace("\n", " ")[:160]
    sql = ("INSERT INTO security_events (username, ip, event, detail, created_at) "
           "VALUES (?, ?, ?, ?, ?)")
    params = (str(user)[:32], ip, event, detail, now_str())
    try:
        if conn is not None:
            conn.execute(sql, params)
        else:
            get_db().execute(sql, params)
    except sqlite3.Error:
        pass


def wants_json():
    return request.path.startswith("/api/")


def error_response(code, message):
    if wants_json():
        return jsonify(error=message, code=code), code
    return render_template("error.html", code=code, message=message), code


def current_client_ip():
    # 不信任客户端可伪造的 X-Forwarded-For；如部署在反向代理后，应只信任代理层写入的真实 IP
    return request.remote_addr or "-"


# ---------------------------------------------------------------- 请求钩子

@app.before_request
def load_user():
    g.user = None
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    uid = session.get("user_id")
    sid = session.get("sid") or ""
    if uid is not None:
        row = get_db().execute(
            "SELECT id, username, phone, role, created_at FROM users WHERE id = ?", (uid,)
        ).fetchone()
        # 服务端会话校验：退出登录或会话过期后删除对应记录，旧 Cookie 即使被复制也无法继续使用
        alive = row is not None and bool(sid) and get_db().execute(
            "SELECT 1 FROM user_sessions WHERE token = ? AND user_id = ?", (sid, uid)
        ).fetchone() is not None
        if not alive:
            session.clear()
        else:
            g.user = row


@app.before_request
def csrf_protect():
    if request.endpoint == "static" or request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None
    expected = session.get("csrf_token") or ""
    supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    if not expected or not supplied or not hmac.compare_digest(str(expected), str(supplied)):
        username = g.user["username"] if g.user is not None else (
            (request.form.get("username") or "-")[:32]
        )
        log_event("csrf_blocked", "拦截跨站写请求: %s %s" % (request.method, request.path),
                  username=username)
        return error_response(403, "请求校验失败（CSRF 令牌缺失或无效），请返回页面刷新后重试。")
    return None


@app.before_request
def login_gate():
    if request.endpoint in ("login", "register", "static") or request.endpoint is None:
        return None
    if g.user is None:
        if wants_json():
            return jsonify(error="未登录或登录已过期", code=401), 401
        return redirect(url_for("login"))
    return None


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
    )
    if request.path.startswith(("/admin", "/orders", "/profile", "/checkout", "/api/")):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------------------------------------------------------- 模板上下文

@app.context_processor
def inject_globals():
    cart_count = 0
    if getattr(g, "user", None) is not None:
        row = get_db().execute(
            "SELECT COALESCE(SUM(quantity), 0) AS c FROM cart_items WHERE user_id = ?",
            (g.user["id"],),
        ).fetchone()
        cart_count = row["c"]
    today_weather, on_duty, pending = None, 0, 0
    my_district = None
    if getattr(g, "user", None) is not None:
        conn = get_db()
        today_weather = get_weather(conn)
        on_duty, pending = rider_snapshot(conn)
        my_district = user_district(conn, g.user["id"])
    return {
        "csrf_token": lambda: session.get("csrf_token", ""),
        "cart_count": cart_count,
        "STATUS_LABELS": STATUS_LABELS,
        "STATUS_CLASS": STATUS_CLASS,
        "EVENT_LABELS": EVENT_LABELS,
        "EVENT_CLASS": EVENT_CLASS,
        "CATEGORIES": CATEGORIES,
        "DISTRICTS": db.DISTRICTS,
        "WISH_STATUS_LABELS": WISH_STATUS_LABELS,
        "WISH_STATUS_CLASS": WISH_STATUS_CLASS,
        "my_district": my_district,
        "today_weather": today_weather,
        "riders_on_duty": on_duty,
        "pending_load": pending,
    }


@app.template_filter("money")
def money_filter(cents):
    return fmt_price(cents)


# ---------------------------------------------------------------- 认证模块

def _render_login(error=None, mode="login", status=200):
    return render_template("login.html", error=error, mode=mode, username=""), status


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("home"))
    if request.method == "GET":
        return _render_login()

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    if len(username) > 32 or len(password) > 128 or not username or not password:
        return _render_login(error="请输入用户名和密码", status=400)

    conn = get_db()
    ip = current_client_ip()
    window_start = now_str(datetime.now() - timedelta(minutes=LOGIN_WINDOW_MINUTES))
    fails = conn.execute(
        "SELECT COUNT(*) AS c FROM security_events WHERE event = 'login_failed' "
        "AND username = ? AND ip = ? AND created_at >= ?",
        (username, ip, window_start),
    ).fetchone()["c"]

    if fails >= LOGIN_MAX_FAILS:
        log_event("login_locked", "账号 %s 连续失败 %d 次，已临时锁定 10 分钟" % (username, fails),
                  username=username)
        return render_template(
            "login.html", mode="login", username=username,
            error="登录失败次数过多，账号已临时锁定，请 %d 分钟后再试。" % LOGIN_WINDOW_MINUTES,
        ), 429

    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    # 无论用户是否存在都执行一次哈希校验，避免通过响应时间枚举用户名
    stored_hash = row["password_hash"] if row is not None else generate_password_hash("dummy-password", method="scrypt")
    ok = check_password_hash(stored_hash, password)
    if row is None or not ok:
        log_event("login_failed", "用户名或密码错误（连续第 %d 次）" % (fails + 1), username=username)
        return _render_login(error="用户名或密码错误", status=401)

    # 登录成功后清空旧会话并重建：生成新的服务端会话令牌，防止会话固定与旧 Cookie 重放
    sid = secrets.token_hex(24)
    conn.execute("INSERT INTO user_sessions (token, user_id, created_at) VALUES (?, ?, ?)",
                 (sid, row["id"], now_str()))
    # 顺手清理该用户两小时前的过期会话记录，避免表无限增长
    conn.execute("DELETE FROM user_sessions WHERE user_id = ? AND created_at < ?",
                 (row["id"], now_str(datetime.now() - timedelta(hours=2))))
    session.clear()
    session["user_id"] = row["id"]
    session["sid"] = sid
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    log_event("login_success", "登录成功，角色：%s" % row["role"], username=row["username"])
    return redirect(url_for("home"))


@app.route("/register", methods=["POST"])
def register():
    if g.user is not None:
        return redirect(url_for("home"))
    username = (request.form.get("username") or "").strip()
    phone = (request.form.get("phone") or "").strip()
    password = request.form.get("password") or ""
    confirm = request.form.get("confirm") or ""

    if not USERNAME_RE.match(username):
        return _render_login("用户名需为 3-20 位中文、字母、数字或下划线", "register", 400)
    if not PHONE_RE.match(phone):
        return _render_login("请输入正确的 11 位手机号", "register", 400)
    if not (8 <= len(password) <= 64) or not re.search(r"[A-Za-z]", password) \
            or not re.search(r"\d", password) or password.lower() in WEAK_PASSWORDS:
        return _render_login("密码需为 8-64 位，且同时包含字母和数字，不能使用常见弱口令", "register", 400)
    if password != confirm:
        return _render_login("两次输入的密码不一致", "register", 400)

    conn = get_db()
    exists = conn.execute(
        "SELECT 1 FROM users WHERE username = ? OR phone = ?", (username, phone)
    ).fetchone()
    if exists:
        return _render_login("用户名或手机号已被注册", "register", 409)
    try:
        conn.execute(
            "INSERT INTO users (username, phone, password_hash, role, created_at) VALUES (?, ?, ?, 'user', ?)",
            (username, phone, generate_password_hash(password, method="scrypt"), now_str()),
        )
    except sqlite3.IntegrityError:
        return _render_login("用户名或手机号已被注册", "register", 409)
    log_event("register", "新用户注册成功", username=username)
    flash("注册成功，请使用新账号登录", "success")
    return redirect(url_for("login"))


@app.route("/logout", methods=["POST"])
def logout():
    username = g.user["username"] if g.user is not None else "-"
    sid = session.get("sid")
    if g.user is not None and sid:
        # 删除服务端会话记录，旧 Cookie 即使被窃取也无法继续使用（其他设备的会话不受影响）
        get_db().execute("DELETE FROM user_sessions WHERE token = ?", (sid,))
    log_event("logout", "用户退出登录", username=username)
    session.clear()
    flash("已安全退出登录", "success")
    return redirect(url_for("login"))


# ---------------------------------------------------------------- 首页与商家

@app.route("/")
def home():
    conn = get_db()
    cat = request.args.get("cat", "全部")
    if cat not in CATEGORIES:
        cat = "全部"
    q = (request.args.get("q") or "").strip()[:30]

    sql = "SELECT * FROM stores WHERE 1 = 1"
    params = []
    if cat != "全部":
        sql += " AND category = ?"
        params.append(cat)
    if q:
        like = "%" + escape_like(q) + "%"
        sql += (" AND (name LIKE ? ESCAPE '\\' OR tags LIKE ? ESCAPE '\\' OR id IN "
                "(SELECT store_id FROM dishes WHERE is_active = 1 AND name LIKE ? ESCAPE '\\'))")
        params += [like, like, like]
    sql += " ORDER BY rating DESC, monthly_sales DESC"
    rows = conn.execute(sql, params).fetchall()
    # 配送费按“当前登录用户的默认宿舍楼 + 今日天气 + 在岗骑手负载”动态报价
    weather = get_weather(conn)
    on_duty, load = rider_snapshot(conn)
    addr = default_address(conn, g.user["id"])
    stores = []
    for r in rows:
        s = dict(r)
        s["quote"] = pricing.quote(s, addr, weather, on_duty, load) if addr is not None else None
        stores.append(s)

    # 想吃榜预览：优先展示本地区高热帖子
    close_expired_wishes(conn)
    uid = g.user["id"]
    my_district = user_district(conn, uid)
    conds, params = ["p.status IN ('OPEN', 'REPLIED')"], []
    if my_district:
        conds.append("p.district = ?")
        params.append(my_district)
    hot_posts = query_wishes(conn, uid, conds, params)[:3]
    wish_stats = {
        "active": conn.execute(
            "SELECT COUNT(*) AS c FROM wish_posts WHERE status IN ('OPEN', 'REPLIED')"
        ).fetchone()["c"],
        "replied": conn.execute(
            "SELECT COUNT(*) AS c FROM wish_posts WHERE status = 'REPLIED'"
        ).fetchone()["c"],
        "collected": conn.execute(
            "SELECT COUNT(*) AS c FROM wish_posts WHERE status = 'COLLECTED'"
        ).fetchone()["c"],
    }
    return render_template("home.html", stores=stores, cat=cat, q=q, default_addr=addr,
                           hot_posts=hot_posts, wish_stats=wish_stats)


@app.route("/store/<int:store_id>")
def store_detail(store_id):
    conn = get_db()
    store = conn.execute("SELECT * FROM stores WHERE id = ?", (store_id,)).fetchone()
    if store is None:
        abort(404)
    dishes = conn.execute(
        "SELECT * FROM dishes WHERE store_id = ? AND is_active = 1 ORDER BY id", (store_id,)
    ).fetchall()
    categories, grouped = [], {}
    for d in dishes:
        if d["category"] not in grouped:
            categories.append(d["category"])
            grouped[d["category"]] = []
        grouped[d["category"]].append(d)

    cart_rows = conn.execute(
        "SELECT dish_id, quantity FROM cart_items WHERE user_id = ?", (g.user["id"],)
    ).fetchall()
    cart_map = {r["dish_id"]: r["quantity"] for r in cart_rows}
    cart_count_store = sum(cart_map.get(d["id"], 0) for d in dishes)
    cart_total = sum(d["price_cents"] * cart_map.get(d["id"], 0) for d in dishes)
    reviews = conn.execute(
        "SELECT r.*, u.username FROM reviews r JOIN users u ON u.id = r.user_id "
        "WHERE r.store_id = ? ORDER BY r.id DESC LIMIT 30", (store_id,)
    ).fetchall()
    addr = default_address(conn, g.user["id"])
    weather = get_weather(conn)
    on_duty, load = rider_snapshot(conn)
    quote = pricing.quote(store, addr, weather, on_duty, load) if addr is not None else None
    return render_template(
        "store.html", store=store, categories=categories, grouped=grouped,
        cart_map=cart_map, reviews=reviews, q="",
        cart_count_store=cart_count_store, cart_total=cart_total,
        quote=quote, default_addr=addr,
    )


# ---------------------------------------------------------------- 购物车 API

def cart_state(conn, user_id):
    rows = conn.execute(
        "SELECT c.dish_id, c.quantity, d.price_cents, d.store_id, s.min_order_cents, s.delivery_fee_cents "
        "FROM cart_items c JOIN dishes d ON d.id = c.dish_id JOIN stores s ON s.id = d.store_id "
        "WHERE c.user_id = ? ORDER BY d.id", (user_id,)
    ).fetchall()
    if not rows:
        return {"store_id": None, "count": 0, "total_cents": 0, "items": {},
                "min_order_cents": 0, "delivery_fee_cents": 0, "delivery_fee_detail": "",
                "reach_min": False}
    total = sum(r["price_cents"] * r["quantity"] for r in rows)
    store = conn.execute("SELECT * FROM stores WHERE id = ?", (rows[0]["store_id"],)).fetchone()
    addr = default_address(conn, user_id)
    if addr is not None:
        q = pricing.quote(store, addr, get_weather(conn), *rider_snapshot(conn))
        fee, fee_detail = q["total_cents"], q["detail"]
    else:
        fee, fee_detail = store["delivery_fee_cents"], "未设置宿舍地址，暂按起步配送费计算"
    return {
        "store_id": rows[0]["store_id"],
        "count": sum(r["quantity"] for r in rows),
        "total_cents": total,
        "items": {str(r["dish_id"]): r["quantity"] for r in rows},
        "min_order_cents": rows[0]["min_order_cents"],
        "delivery_fee_cents": fee,
        "delivery_fee_detail": fee_detail,
        "reach_min": total >= rows[0]["min_order_cents"],
    }


@app.route("/api/cart/add", methods=["POST"])
def api_cart_add():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="请求格式错误", code=400), 400
    dish_id = data.get("dish_id")
    delta = data.get("delta", 1)
    if type(dish_id) is not int or type(delta) is not int or delta not in (1, -1):
        return jsonify(error="参数不合法", code=400), 400
    # 注意：即使客户端传入 price / total 等字段也一律忽略，金额只信服务端数据库

    conn = get_db()
    uid = g.user["id"]
    try:
        with transaction(conn):
            dish = conn.execute(
                "SELECT id, store_id, name, stock, is_active FROM dishes WHERE id = ?", (dish_id,)
            ).fetchone()
            if dish is None or dish["is_active"] != 1:
                raise BusinessError("菜品不存在或已下架")
            row = conn.execute(
                "SELECT quantity FROM cart_items WHERE user_id = ? AND dish_id = ?", (uid, dish_id)
            ).fetchone()
            old_qty = row["quantity"] if row else 0
            if delta == -1:
                if old_qty <= 0:
                    raise BusinessError("购物车中没有该菜品")
                if old_qty == 1:
                    conn.execute("DELETE FROM cart_items WHERE user_id = ? AND dish_id = ?", (uid, dish_id))
                else:
                    conn.execute(
                        "UPDATE cart_items SET quantity = ? WHERE user_id = ? AND dish_id = ?",
                        (old_qty - 1, uid, dish_id),
                    )
            else:
                new_qty = old_qty + 1
                if new_qty > 99:
                    raise BusinessError("单个菜品最多购买 99 份")
                if new_qty > dish["stock"]:
                    raise BusinessError("「%s」库存不足，仅剩 %d 份" % (dish["name"], dish["stock"]))
                # 外卖购物车同一时间只保留一家店的商品，切换商家时清空旧购物车
                other = conn.execute(
                    "SELECT 1 FROM cart_items c JOIN dishes d ON d.id = c.dish_id "
                    "WHERE c.user_id = ? AND d.store_id != ? LIMIT 1", (uid, dish["store_id"])
                ).fetchone()
                if other:
                    conn.execute("DELETE FROM cart_items WHERE user_id = ?", (uid,))
                conn.execute(
                    "INSERT INTO cart_items (user_id, dish_id, quantity) VALUES (?, ?, ?) "
                    "ON CONFLICT(user_id, dish_id) DO UPDATE SET quantity = excluded.quantity",
                    (uid, dish_id, new_qty),
                )
    except BusinessError as e:
        return jsonify(error=str(e), code=400), 400
    return jsonify(cart_state(conn, uid))


@app.route("/api/cart/clear", methods=["POST"])
def api_cart_clear():
    conn = get_db()
    conn.execute("DELETE FROM cart_items WHERE user_id = ?", (g.user["id"],))
    return jsonify(cart_state(conn, g.user["id"]))


# ---------------------------------------------------------------- 结算与订单

def parse_price_to_cents(raw):
    try:
        d = Decimal(str(raw).strip())
    except (InvalidOperation, ValueError):
        return None
    if not d.is_finite() or d.as_tuple().exponent < -2:
        return None
    if d < Decimal("0.01") or d > Decimal("9999.99"):
        return None
    return int((d * 100).to_integral_value())


def generate_order_no(conn):
    for _ in range(5):
        no = "WM" + datetime.now().strftime("%Y%m%d%H%M%S") + "%04d" % secrets.randbelow(10000)
        if conn.execute("SELECT 1 FROM orders WHERE order_no = ?", (no,)).fetchone() is None:
            return no
    raise BusinessError("系统繁忙，请稍后重试")


def create_order(conn, user_id, address_id, remark, idem_key, wish_post_id=None):
    """在单个事务中完成：校验地址 → 校验并扣减库存 → 生成订单 → 清空购物车。"""
    existing = conn.execute(
        "SELECT id FROM orders WHERE user_id = ? AND idem_key = ?", (user_id, idem_key)
    ).fetchone()
    if existing is not None:
        return existing["id"], False

    if wish_post_id is not None:
        # 关联想吃帖：必须是本人发布、仍在征集期内且尚未收录/关闭
        wpost = conn.execute(
            "SELECT * FROM wish_posts WHERE id = ? AND user_id = ?", (wish_post_id, user_id)
        ).fetchone()
        if wpost is None:
            raise BusinessError("关联的想吃帖不存在或不属于当前用户")
        if wpost["status"] not in ("OPEN", "REPLIED") or wpost["expires_at"] < now_str():
            raise BusinessError("关联的想吃帖已收录、已关闭或已过期，请重新选择")

    address = conn.execute(
        "SELECT a.*, b.name AS building_name, b.pos_x AS pos_x, b.pos_y AS pos_y "
        "FROM addresses a JOIN dorm_buildings b ON b.id = a.building_id "
        "WHERE a.id = ? AND a.user_id = ?", (address_id, user_id)
    ).fetchone()
    if address is None:
        raise BusinessError("收货地址无效，请重新选择")

    items = conn.execute(
        "SELECT c.dish_id, c.quantity, d.name, d.price_cents, d.stock, d.is_active, d.store_id "
        "FROM cart_items c JOIN dishes d ON d.id = c.dish_id WHERE c.user_id = ? AND d.is_active = 1 "
        "ORDER BY d.id", (user_id,)
    ).fetchall()
    if not items:
        raise BusinessError("购物车为空，请先选购商品")

    store = conn.execute("SELECT * FROM stores WHERE id = ?", (items[0]["store_id"],)).fetchone()
    subtotal = sum(i["price_cents"] * i["quantity"] for i in items)
    if subtotal < store["min_order_cents"]:
        raise BusinessError("未达起送价 ¥%s，还差 ¥%s" % (
            fmt_price(store["min_order_cents"]), fmt_price(store["min_order_cents"] - subtotal)))
    # 配送费在服务端事务内按“商家-宿舍楼距离 + 当日天气 + 在岗骑手与待配送负载”重新计算，
    # 客户端表单中的任何配送费、距离字段一律忽略
    weather = get_weather(conn)
    on_duty, load = rider_snapshot(conn)
    quote = pricing.quote(store, address, weather, on_duty, load)
    if not quote["available"]:
        raise BusinessError("当前暂无在岗骑手，暂时无法接单，请稍后再试")
    total = subtotal + quote["total_cents"]

    # 条件更新：只有 is_active=1 且库存足够时才扣减，防止并发超卖
    for i in items:
        cur = conn.execute(
            "UPDATE dishes SET stock = stock - ?, monthly_sales = monthly_sales + ? "
            "WHERE id = ? AND is_active = 1 AND stock >= ?",
            (i["quantity"], i["quantity"], i["dish_id"], i["quantity"]),
        )
        if cur.rowcount != 1:
            raise BusinessError("「%s」库存不足，请返回购物车调整数量" % i["name"])

    ts = now_str()
    order_no = generate_order_no(conn)
    cur = conn.execute(
        "INSERT INTO orders (order_no, user_id, store_id, contact_name, contact_phone, address_detail, "
        "remark, items_amount_cents, delivery_fee_cents, total_cents, status, idem_key, distance_m, fee_detail, "
        "wish_post_id, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_PAY', ?, ?, ?, ?, ?, ?)",
        (order_no, user_id, store["id"], address["contact_name"], address["phone"],
         address_text(address["building_name"], address["room"]),
         remark, subtotal, quote["total_cents"], total, idem_key, quote["distance_m"], quote["detail"],
         wish_post_id, ts, ts),
    )
    order_id = cur.lastrowid
    for i in items:
        conn.execute(
            "INSERT INTO order_items (order_id, dish_id, dish_name, unit_price_cents, quantity) "
            "VALUES (?, ?, ?, ?, ?)",
            (order_id, i["dish_id"], i["name"], i["price_cents"], i["quantity"]),
        )
    conn.execute("DELETE FROM cart_items WHERE user_id = ?", (user_id,))
    return order_id, True


def fetch_own_order(conn, order_id, user_id):
    return conn.execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, user_id)
    ).fetchone()


@app.route("/checkout")
def checkout():
    conn = get_db()
    uid = g.user["id"]
    items = conn.execute(
        "SELECT c.quantity, d.id AS dish_id, d.name, d.price_cents, d.icon, d.store_id "
        "FROM cart_items c JOIN dishes d ON d.id = c.dish_id WHERE c.user_id = ? AND d.is_active = 1 "
        "ORDER BY d.id", (uid,)
    ).fetchall()
    if not items:
        flash("购物车还是空的，先去挑点好吃的吧", "info")
        return redirect(url_for("home"))
    store = conn.execute("SELECT * FROM stores WHERE id = ?", (items[0]["store_id"],)).fetchone()
    addr_rows = conn.execute(
        "SELECT a.*, b.name AS building_name, b.code AS building_code, b.zone AS building_zone, "
        "b.pos_x AS pos_x, b.pos_y AS pos_y FROM addresses a JOIN dorm_buildings b ON b.id = a.building_id "
        "WHERE a.user_id = ? ORDER BY a.is_default DESC, a.id DESC", (uid,)
    ).fetchall()
    weather = get_weather(conn)
    on_duty, load = rider_snapshot(conn)
    addresses = []
    for r in addr_rows:
        a = dict(r)
        a["quote"] = pricing.quote(store, r, weather, on_duty, load)
        a["full_text"] = address_text(a["building_name"], a["room"])
        addresses.append(a)
    subtotal = sum(i["price_cents"] * i["quantity"] for i in items)
    first = addresses[0] if addresses else None
    fee = first["quote"]["total_cents"] if first else 0
    # 可关联的本人想吃帖：仍在征集期且未收录/未关闭
    own_posts = conn.execute(
        "SELECT id, district, dish_name, flavor, status FROM wish_posts "
        "WHERE user_id = ? AND status IN ('OPEN', 'REPLIED') AND expires_at >= ? ORDER BY id DESC",
        (uid, now_str()),
    ).fetchall()
    try:
        preselect_wish = int(request.args.get("wish_id") or 0)
    except ValueError:
        preselect_wish = 0
    return render_template(
        "checkout.html", store=store, items=items, addresses=addresses, first=first,
        quote=(first["quote"] if first else None), subtotal=subtotal, fee=fee, total=subtotal + fee,
        idem_key=secrets.token_urlsafe(16), on_duty=on_duty, load=load, q="",
        own_posts=own_posts, preselect_wish=preselect_wish,
    )


@app.route("/checkout", methods=["POST"])
def checkout_submit():
    conn = get_db()
    uid = g.user["id"]
    try:
        address_id = int(request.form.get("address_id") or 0)
    except ValueError:
        address_id = 0
    remark = (request.form.get("remark") or "").strip()
    idem_key = (request.form.get("idem_key") or "").strip()
    if len(remark) > 100:
        flash("订单备注最多 100 个字", "error")
        return redirect(url_for("checkout"))
    if not IDEM_RE.match(idem_key):
        flash("页面已过期，请刷新结算页后重试", "error")
        return redirect(url_for("checkout"))
    wish_raw = (request.form.get("wish_post_id") or "").strip()
    wish_post_id = None
    if wish_raw:
        if not wish_raw.isdigit():
            flash("关联的想吃帖参数不合法", "error")
            return redirect(url_for("checkout"))
        wish_post_id = int(wish_raw)

    try:
        with transaction(conn):
            order_id, created = create_order(conn, uid, address_id, remark, idem_key, wish_post_id)
        if created:
            order = conn.execute("SELECT order_no, total_cents FROM orders WHERE id = ?", (order_id,)).fetchone()
            log_event("order_created", "订单 %s，金额 ¥%s" % (order["order_no"], fmt_price(order["total_cents"])))
        else:
            flash("订单已提交成功，请勿重复提交", "info")
    except BusinessError as e:
        flash(str(e), "error")
        return redirect(url_for("checkout"))
    return redirect(url_for("order_detail", order_id=order_id))


def load_order_detail(conn, order_id, user_id, is_admin=False):
    if is_admin:
        order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    else:
        order = fetch_own_order(conn, order_id, user_id)
    if order is None:
        abort(404)
    items = conn.execute(
        "SELECT * FROM order_items WHERE order_id = ? ORDER BY id", (order_id,)
    ).fetchall()
    store = conn.execute("SELECT * FROM stores WHERE id = ?", (order["store_id"],)).fetchone()
    review = conn.execute("SELECT * FROM reviews WHERE order_id = ?", (order_id,)).fetchone()
    return order, items, store, review


@app.route("/orders")
def orders():
    conn = get_db()
    status = request.args.get("status", "ALL")
    if status not in STATUS_LABELS and status != "ALL":
        status = "ALL"
    sql = ("SELECT o.*, s.name AS store_name, s.icon AS store_icon, "
           "(SELECT GROUP_CONCAT(dish_name || ' ×' || quantity, '、') FROM order_items WHERE order_id = o.id) AS items_text "
           "FROM orders o JOIN stores s ON s.id = o.store_id WHERE o.user_id = ?")
    params = [g.user["id"]]
    if status != "ALL":
        sql += " AND o.status = ?"
        params.append(status)
    sql += " ORDER BY o.id DESC LIMIT 100"
    rows = conn.execute(sql, params).fetchall()
    tabs = [("ALL", "全部")] + [(k, v) for k, v in STATUS_LABELS.items() if k != "CANCELLED"]
    return render_template("orders.html", orders=rows, status=status, tabs=tabs, q="")


@app.route("/orders/<int:order_id>")
def order_detail(order_id):
    conn = get_db()
    uid = g.user["id"]
    order, items, store, review = load_order_detail(conn, order_id, uid)
    steps = ["PENDING_PAY", "PAID", "ACCEPTED", "DELIVERING", "COMPLETED"]
    step_index = steps.index(order["status"]) if order["status"] in steps else -1
    wish_post, can_resolve, wish_used = None, False, False
    if order["wish_post_id"]:
        row = conn.execute(WISH_SELECT + " WHERE p.id = ?", (uid, order["wish_post_id"])).fetchone()
        if row is not None:
            wish_post = decorate_wish(row, uid)
            used = conn.execute(
                "SELECT 1 FROM wish_resolutions WHERE post_id = ? AND order_id = ?",
                (wish_post["id"], order_id),
            ).fetchone()
            wish_used = used is not None
            can_resolve = (wish_post["is_owner"] and order["status"] == "COMPLETED"
                           and wish_post["active"] and not wish_post["expired"] and not wish_used)
    return render_template("order_detail.html", order=order, items=items, store=store,
                           review=review, steps=steps, step_index=step_index, q="",
                           wish_post=wish_post, can_resolve=can_resolve, wish_used=wish_used)


@app.route("/orders/<int:order_id>/pay", methods=["POST"])
def order_pay(order_id):
    conn = get_db()
    uid = g.user["id"]
    if fetch_own_order(conn, order_id, uid) is None:
        abort(404)
    with transaction(conn):
        ts = now_str()
        cur = conn.execute(
            "UPDATE orders SET status = 'PAID', paid_at = ?, updated_at = ? "
            "WHERE id = ? AND user_id = ? AND status = 'PENDING_PAY'", (ts, ts, order_id, uid)
        )
    if cur.rowcount == 1:
        log_event("order_paid", "订单 #%d 支付成功" % order_id)
        flash("支付成功，已通知商家接单", "success")
    else:
        flash("当前订单状态不支持支付", "error")
    return redirect(url_for("order_detail", order_id=order_id))


@app.route("/orders/<int:order_id>/cancel", methods=["POST"])
def order_cancel(order_id):
    conn = get_db()
    uid = g.user["id"]
    if fetch_own_order(conn, order_id, uid) is None:
        abort(404)
    cancelled = False
    with transaction(conn):
        cur = conn.execute(
            "UPDATE orders SET status = 'CANCELLED', updated_at = ? "
            "WHERE id = ? AND user_id = ? AND status IN ('PENDING_PAY', 'PAID')", (now_str(), order_id, uid)
        )
        if cur.rowcount == 1:
            cancelled = True
            for it in conn.execute("SELECT dish_id, quantity FROM order_items WHERE order_id = ?", (order_id,)):
                conn.execute(
                    "UPDATE dishes SET stock = stock + ?, "
                    "monthly_sales = CASE WHEN monthly_sales >= ? THEN monthly_sales - ? ELSE 0 END "
                    "WHERE id = ?", (it["quantity"], it["quantity"], it["quantity"], it["dish_id"])
                )
    if cancelled:
        log_event("order_cancelled", "订单 #%d 已取消并回补库存" % order_id)
        flash("订单已取消，库存已退回", "success")
    else:
        flash("商家已接单，当前状态无法取消", "error")
    return redirect(url_for("order_detail", order_id=order_id))


@app.route("/orders/<int:order_id>/confirm", methods=["POST"])
def order_confirm(order_id):
    conn = get_db()
    uid = g.user["id"]
    if fetch_own_order(conn, order_id, uid) is None:
        abort(404)
    cur = conn.execute(
        "UPDATE orders SET status = 'COMPLETED', updated_at = ? "
        "WHERE id = ? AND user_id = ? AND status = 'DELIVERING'", (now_str(), order_id, uid)
    )
    if cur.rowcount == 1:
        log_event("order_confirmed", "订单 #%d 用户确认收货" % order_id)
        flash("已确认收货，欢迎评价本次体验", "success")
    else:
        flash("当前订单状态无法确认收货", "error")
    return redirect(url_for("order_detail", order_id=order_id))


@app.route("/orders/<int:order_id>/review", methods=["POST"])
def order_review(order_id):
    conn = get_db()
    uid = g.user["id"]
    if fetch_own_order(conn, order_id, uid) is None:
        abort(404)
    rating_raw = (request.form.get("rating") or "").strip()
    content = (request.form.get("content") or "").replace("\x00", "").strip()
    if rating_raw not in ("1", "2", "3", "4", "5"):
        flash("请选择 1-5 星评分", "error")
        return redirect(url_for("order_detail", order_id=order_id))
    if not (2 <= len(content) <= 200):
        flash("评价内容需为 2-200 个字", "error")
        return redirect(url_for("order_detail", order_id=order_id))
    try:
        with transaction(conn):
            cur = conn.execute(
                "UPDATE orders SET reviewed = 1, updated_at = ? "
                "WHERE id = ? AND user_id = ? AND status = 'COMPLETED' AND reviewed = 0",
                (now_str(), order_id, uid),
            )
            if cur.rowcount != 1:
                raise BusinessError("该订单暂不可评价")
            order = conn.execute("SELECT store_id FROM orders WHERE id = ?", (order_id,)).fetchone()
            conn.execute(
                "INSERT INTO reviews (order_id, user_id, store_id, rating, content, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (order_id, uid, order["store_id"], int(rating_raw), content, now_str()),
            )
    except BusinessError as e:
        flash(str(e), "error")
        return redirect(url_for("order_detail", order_id=order_id))
    except sqlite3.IntegrityError:
        flash("该订单已评价过", "error")
        return redirect(url_for("order_detail", order_id=order_id))
    log_event("review_added", "订单 #%d 发表 %s 星评价" % (order_id, rating_raw))
    flash("评价发布成功，感谢你的反馈", "success")
    return redirect(url_for("order_detail", order_id=order_id))


# ---------------------------------------------------------------- 想吃榜（社区化需求匹配）

CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

WISH_SELECT = (
    "SELECT p.*, u.username, "
    "(SELECT COUNT(*) FROM wish_votes v WHERE v.post_id = p.id AND v.value = 1) AS up_count, "
    "(SELECT COUNT(*) FROM wish_votes v WHERE v.post_id = p.id AND v.value = -1) AS down_count, "
    "(SELECT COUNT(*) FROM wish_comments c WHERE c.post_id = p.id) AS comment_count, "
    "(SELECT COUNT(*) FROM wish_comments c WHERE c.post_id = p.id AND c.kind = 'NEW_DISH') AS new_dish_count, "
    "(SELECT value FROM wish_votes v WHERE v.post_id = p.id AND v.user_id = ?) AS my_vote, "
    "COALESCE(cs.name, '') AS collected_store_name, COALESCE(cd.name, '') AS collected_dish_name, "
    "COALESCE(o.order_no, '') AS collected_order_no "
    "FROM wish_posts p JOIN users u ON u.id = p.user_id "
    "LEFT JOIN stores cs ON cs.id = p.collected_store_id "
    "LEFT JOIN dishes cd ON cd.id = p.collected_dish_id "
    "LEFT JOIN orders o ON o.id = p.collected_order_id "
)


def clean_text(raw, limit=None):
    text = CTRL_RE.sub("", raw or "").strip()
    return text[:limit] if limit is not None else text


def user_district(conn, user_id):
    """用户所属地区 = 默认收货地址所在宿舍楼的行政区；未设置地址时返回 None。"""
    row = conn.execute(
        "SELECT b.district FROM addresses a JOIN dorm_buildings b ON b.id = a.building_id "
        "WHERE a.user_id = ? ORDER BY a.is_default DESC, a.id DESC LIMIT 1", (user_id,)
    ).fetchone()
    return row["district"] if row is not None else None


def close_expired_wishes(conn):
    """超过 30 天有效期的征集帖（OPEN / REPLIED）自动关闭。"""
    ts = now_str()
    with transaction(conn):
        cur = conn.execute(
            "UPDATE wish_posts SET status = 'CLOSED', closed_at = ?, updated_at = ? "
            "WHERE status IN ('OPEN', 'REPLIED') AND expires_at < ?", (ts, ts, ts)
        )
        count = cur.rowcount
    if count:
        log_event("wish_expired", "超过 %d 天有效期自动关闭 %d 条想吃帖" % (WISH_EXPIRE_DAYS, count), conn=conn)
    return count


def decorate_wish(row, uid):
    d = dict(row)
    # 热度模型：赞同×2 + 商家上新回应×3 + 留言×1 − 反对×1；反对票只降低热度，不隐藏不折叠
    d["heat"] = d["up_count"] * 2 + d["new_dish_count"] * 3 + d["comment_count"] - d["down_count"]
    d["status_label"] = WISH_STATUS_LABELS.get(d["status"], d["status"])
    d["status_class"] = WISH_STATUS_CLASS.get(d["status"], "muted")
    d["is_owner"] = d["user_id"] == uid
    d["active"] = d["status"] in ("OPEN", "REPLIED")
    d["expired"] = d["expires_at"] < now_str()
    return d


def query_wishes(conn, uid, conditions=None, params=None, order="hot"):
    sql = WISH_SELECT
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    rows = conn.execute(sql, [uid] + list(params or [])).fetchall()
    posts = [decorate_wish(r, uid) for r in rows]
    if order == "collected":
        posts.sort(key=lambda x: ((x["collected_at"] or ""), x["id"]), reverse=True)
    else:
        posts.sort(key=lambda x: (-x["heat"], -x["up_count"], -x["id"]))
    return posts


def parse_wish_filters(conn, uid):
    q = clean_text(request.args.get("q"), 30)
    district = (request.args.get("district") or "").strip()
    if district not in db.DISTRICTS:
        district = ""
    scope = (request.args.get("scope") or "local").strip()
    if scope not in ("local", "other", "all"):
        scope = "local"
    my_d = user_district(conn, uid)
    if district:
        scope = "district"
    elif scope == "local" and my_d is None:
        scope = "all"
    return q, district, scope, my_d


def wish_area_sql(district, scope, my_d, params, col="p.district"):
    if district:
        params.append(district)
        return " AND %s = ?" % col
    if scope == "local":
        params.append(my_d)
        return " AND %s = ?" % col
    if scope == "other":
        params.append(my_d)
        return " AND %s != ?" % col
    return ""


def wish_search_sql(q, params, cols):
    like = "%" + escape_like(q) + "%"
    parts = ["%s LIKE ? ESCAPE '\\'" % c for c in cols]
    params.extend([like] * len(cols))
    return " AND (" + " OR ".join(parts) + ")"


def safe_back(default_url):
    nxt = (request.form.get("next") or "").strip()
    if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt and len(nxt) <= 200:
        return redirect(nxt)
    return redirect(default_url)


def load_wish(conn, post_id, uid):
    row = conn.execute(WISH_SELECT + " WHERE p.id = ?", (uid, post_id)).fetchone()
    return decorate_wish(row, uid) if row is not None else None


@app.route("/wishes")
def wish_board():
    conn = get_db()
    close_expired_wishes(conn)
    uid = g.user["id"]
    q, district, scope, my_d = parse_wish_filters(conn, uid)
    conds, params = ["p.status IN ('OPEN', 'REPLIED')"], []
    area = wish_area_sql(district, scope, my_d, params)
    if area:
        conds.append(area[5:])
    if q:
        conds.append(wish_search_sql(q, params, ["p.dish_name", "p.flavor", "p.detail", "p.expected_store",
                                                  "p.district", "u.username"])[5:])
    posts = query_wishes(conn, uid, conds, params, order="hot")
    stats = {
        "total": conn.execute(
            "SELECT COUNT(*) AS c FROM wish_posts WHERE status IN ('OPEN', 'REPLIED')"
        ).fetchone()["c"],
        "local": conn.execute(
            "SELECT COUNT(*) AS c FROM wish_posts WHERE status IN ('OPEN', 'REPLIED') AND district = ?",
            (my_d,),
        ).fetchone()["c"] if my_d else 0,
        "replied": conn.execute(
            "SELECT COUNT(*) AS c FROM wish_posts WHERE status = 'REPLIED'"
        ).fetchone()["c"],
        "collected": conn.execute(
            "SELECT COUNT(*) AS c FROM wish_posts WHERE status = 'COLLECTED'"
        ).fetchone()["c"],
    }
    return render_template("wish_board.html", posts=posts, q=q, scope=scope, district=district,
                           my_district=my_d, stats=stats)


@app.route("/wishes/new", methods=["GET", "POST"])
def wish_new():
    conn = get_db()
    uid = g.user["id"]
    close_expired_wishes(conn)
    my_d = user_district(conn, uid)
    if request.method == "GET":
        preselect = request.args.get("district") or my_d or db.DISTRICTS[0]
        if preselect not in db.DISTRICTS:
            preselect = db.DISTRICTS[0]
        return render_template("wish_new.html", form={"district": preselect}, q="")

    dish_name = clean_text(request.form.get("dish_name"))
    flavor = clean_text(request.form.get("flavor"))
    expected_store = clean_text(request.form.get("expected_store"))
    detail = clean_text(request.form.get("detail"))
    district = (request.form.get("district") or "").strip()
    budget_raw = (request.form.get("budget") or "").strip()

    def fail(msg):
        flash(msg, "error")
        return redirect(url_for("wish_new"))

    if not (2 <= len(dish_name) <= 30):
        return fail("菜品名称需为 2-30 个字")
    if len(flavor) > 40:
        return fail("口味描述最多 40 个字")
    if len(expected_store) > 30:
        return fail("期望商家最多 30 个字")
    if len(detail) > 300:
        return fail("详细描述最多 300 个字")
    if district not in db.DISTRICTS:
        return fail("请选择合法的城市行政区")
    budget_cents = 0
    if budget_raw:
        budget_cents = parse_price_to_cents(budget_raw)
        if budget_cents is None:
            return fail("预算格式不正确（0.01 - 9999.99，最多两位小数）")

    key = db.dish_key(dish_name)
    if not key:
        return fail("菜品名称需包含有效文字")
    today = today_str()
    dup = conn.execute(
        "SELECT 1 FROM wish_posts WHERE user_id = ? AND district = ? AND dish_key = ? AND post_date = ?",
        (uid, district, key, today),
    ).fetchone()
    if dup is not None:
        return fail("今天已在「%s」发布过「%s」，同一地区同一道菜每天只能发布一次" % (district, dish_name))

    ts = now_str()
    expires = now_str(datetime.now() + timedelta(days=WISH_EXPIRE_DAYS))
    try:
        with transaction(conn):
            conn.execute(
                "INSERT INTO wish_posts (user_id, district, dish_name, dish_key, flavor, expected_store, "
                "budget_cents, detail, status, post_date, created_at, updated_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)",
                (uid, district, dish_name, key, flavor, expected_store, budget_cents, detail,
                 today, ts, ts, expires),
            )
    except sqlite3.IntegrityError:
        return fail("今天已在「%s」发布过「%s」，同一地区同一道菜每天只能发布一次" % (district, dish_name))
    log_event("wish_created", "发布想吃帖「%s」（%s），%d 天后自动关闭" % (dish_name, district, WISH_EXPIRE_DAYS))
    flash("想吃帖发布成功，已进入「%s」想吃榜" % district, "success")
    return redirect(url_for("wish_board", scope="local"))


@app.route("/wishes/collected")
def wish_collected():
    conn = get_db()
    close_expired_wishes(conn)
    uid = g.user["id"]
    q, district, scope, my_d = parse_wish_filters(conn, uid)
    conds, params = ["p.status = 'COLLECTED'"], []
    area = wish_area_sql(district, scope, my_d, params)
    if area:
        conds.append(area[5:])
    if q:
        conds.append(wish_search_sql(q, params, ["p.dish_name", "p.flavor", "p.detail", "p.district",
                                                  "u.username", "cs.name", "cd.name"])[5:])
    posts = query_wishes(conn, uid, conds, params, order="collected")
    total = conn.execute("SELECT COUNT(*) AS c FROM wish_posts WHERE status = 'COLLECTED'").fetchone()["c"]
    return render_template("wish_collected.html", posts=posts, q=q, scope=scope, district=district,
                           my_district=my_d, total=total)


@app.route("/wishes/<int:post_id>")
def wish_detail(post_id):
    conn = get_db()
    close_expired_wishes(conn)
    uid = g.user["id"]
    post = load_wish(conn, post_id, uid)
    if post is None:
        abort(404)
    comments = conn.execute(
        "SELECT c.*, u.username, s.name AS store_name, d.name AS dish_name, d.is_active AS dish_active, "
        "d.store_id AS dish_store_id FROM wish_comments c JOIN users u ON u.id = c.user_id "
        "LEFT JOIN stores s ON s.id = c.store_id LEFT JOIN dishes d ON d.id = c.dish_id "
        "WHERE c.post_id = ? ORDER BY c.id", (post_id,)
    ).fetchall()
    resolutions = conn.execute(
        "SELECT r.*, o.order_no, s.name AS store_name, d.name AS dish_name FROM wish_resolutions r "
        "LEFT JOIN orders o ON o.id = r.order_id LEFT JOIN stores s ON s.id = r.store_id "
        "LEFT JOIN dishes d ON d.id = r.dish_id WHERE r.post_id = ? ORDER BY r.id DESC", (post_id,)
    ).fetchall()
    linked_orders = []
    if post["is_owner"]:
        used = {r["order_id"] for r in conn.execute(
            "SELECT order_id FROM wish_resolutions WHERE post_id = ?", (post_id,)).fetchall()}
        rows = conn.execute(
            "SELECT o.*, s.name AS store_name FROM orders o JOIN stores s ON s.id = o.store_id "
            "WHERE o.wish_post_id = ? AND o.user_id = ? AND o.status = 'COMPLETED' ORDER BY o.id DESC",
            (post_id, uid),
        ).fetchall()
        linked_orders = [r for r in rows if r["id"] not in used]
    can_reopen = post["is_owner"] and post["status"] == "COLLECTED" and not post["expired"]
    is_admin = g.user["role"] == "admin"
    stores = conn.execute("SELECT * FROM stores ORDER BY id").fetchall() if is_admin else []
    dishes = conn.execute(
        "SELECT * FROM dishes WHERE is_active = 1 ORDER BY store_id, id"
    ).fetchall() if is_admin else []
    return render_template("wish_detail.html", post=post, comments=comments, resolutions=resolutions,
                           linked_orders=linked_orders, can_reopen=can_reopen, stores=stores,
                           dishes=dishes, q="")


@app.route("/wishes/<int:post_id>/vote", methods=["POST"])
def wish_vote(post_id):
    conn = get_db()
    uid = g.user["id"]
    close_expired_wishes(conn)
    post = load_wish(conn, post_id, uid)
    if post is None:
        abort(404)
    raw = (request.form.get("value") or "").strip()
    if raw not in ("1", "-1"):
        flash("投票参数不合法", "error")
        return safe_back(url_for("wish_detail", post_id=post_id))
    value = int(raw)
    if not post["active"]:
        flash("该帖子当前不可投票（已收录或已关闭）", "error")
        return safe_back(url_for("wish_detail", post_id=post_id))
    if post["is_owner"]:
        flash("不能给自己的想吃帖投票", "error")
        return safe_back(url_for("wish_detail", post_id=post_id))
    try:
        with transaction(conn):
            existing = conn.execute(
                "SELECT id, value FROM wish_votes WHERE post_id = ? AND user_id = ?", (post_id, uid)
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO wish_votes (post_id, user_id, value, created_at) VALUES (?, ?, ?, ?)",
                    (post_id, uid, value, now_str()),
                )
                action = "赞同" if value == 1 else "反对"
            elif existing["value"] == value:
                conn.execute("DELETE FROM wish_votes WHERE id = ?", (existing["id"],))
                action = "取消投票"
            else:
                conn.execute(
                    "UPDATE wish_votes SET value = ?, created_at = ? WHERE id = ?",
                    (value, now_str(), existing["id"]),
                )
                action = "改为赞同" if value == 1 else "改为反对"
    except sqlite3.IntegrityError:
        flash("投票冲突，请刷新后重试", "error")
        return safe_back(url_for("wish_detail", post_id=post_id))
    log_event("wish_vote", "对想吃帖 #%d %s" % (post_id, action))
    flash("已%s，帖子热度已重新计算" % action, "success")
    return safe_back(url_for("wish_detail", post_id=post_id))


@app.route("/wishes/<int:post_id>/comment", methods=["POST"])
def wish_comment(post_id):
    conn = get_db()
    uid = g.user["id"]
    close_expired_wishes(conn)
    post = load_wish(conn, post_id, uid)
    if post is None:
        abort(404)
    content = clean_text(request.form.get("content"))
    if not post["active"]:
        flash("该帖子当前不可留言（已收录或已关闭）", "error")
        return safe_back(url_for("wish_detail", post_id=post_id))
    if not (1 <= len(content) <= 200):
        flash("留言内容需为 1-200 个字", "error")
        return safe_back(url_for("wish_detail", post_id=post_id))
    with transaction(conn):
        conn.execute(
            "INSERT INTO wish_comments (post_id, user_id, role, kind, content, created_at) "
            "VALUES (?, ?, 'user', 'COMMENT', ?, ?)",
            (post_id, uid, content, now_str()),
        )
    log_event("wish_comment", "在想吃帖 #%d 下留言" % post_id)
    flash("留言已发布", "success")
    return safe_back(url_for("wish_detail", post_id=post_id))


def _check_resolvable_order(conn, post, uid, order_id):
    """校验“关联订单 + 订单已完成”两项客观条件；第三项“贴主满意”由调用方确认。"""
    order = conn.execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, uid)
    ).fetchone()
    if order is None or order["wish_post_id"] != post["id"]:
        raise BusinessError("该订单未关联本想吃帖，不满足收录条件（需有关联订单）")
    if order["status"] != "COMPLETED":
        raise BusinessError("关联订单尚未完成，暂不能收录（需订单已完成）")
    return order


@app.route("/wishes/<int:post_id>/satisfy", methods=["POST"])
def wish_satisfy(post_id):
    conn = get_db()
    uid = g.user["id"]
    close_expired_wishes(conn)
    post = load_wish(conn, post_id, uid)
    if post is None:
        abort(404)
    if not post["is_owner"]:
        abort(403)
    try:
        order_id = int((request.form.get("order_id") or "0").strip())
    except ValueError:
        order_id = 0
    try:
        with transaction(conn):
            if post["status"] not in ("OPEN", "REPLIED"):
                raise BusinessError("当前帖子状态不可收录（仅征集口味中 / 商家已回应的帖子可收录）")
            if post["expired"]:
                raise BusinessError("帖子已超过 30 天有效期，无法收录")
            order = _check_resolvable_order(conn, post, uid, order_id)
            used = conn.execute(
                "SELECT 1 FROM wish_resolutions WHERE post_id = ? AND order_id = ?", (post_id, order_id)
            ).fetchone()
            if used is not None:
                raise BusinessError("该订单已用于收录过本帖子，请使用新的已完成订单")
            items = conn.execute(
                "SELECT dish_id, dish_name FROM order_items WHERE order_id = ? ORDER BY id", (order_id,)
            ).fetchall()
            dish_id = None
            for it in items:
                key = db.dish_key(it["dish_name"])
                if key and (key == post["dish_key"] or post["dish_key"] in key or key in post["dish_key"]):
                    dish_id = it["dish_id"]
                    break
            if dish_id is None and items:
                dish_id = items[0]["dish_id"]
            ts = now_str()
            cur = conn.execute(
                "UPDATE wish_posts SET status = 'COLLECTED', collected_at = ?, collected_store_id = ?, "
                "collected_dish_id = ?, collected_order_id = ?, updated_at = ? "
                "WHERE id = ? AND status IN ('OPEN', 'REPLIED')",
                (ts, order["store_id"], dish_id, order_id, ts, post_id),
            )
            if cur.rowcount != 1:
                raise BusinessError("帖子状态已变化，请刷新后重试")
            conn.execute(
                "INSERT INTO wish_resolutions (post_id, order_id, store_id, dish_id, resolved_at) "
                "VALUES (?, ?, ?, ?, ?)", (post_id, order_id, order["store_id"], dish_id, ts),
            )
            conn.execute(
                "INSERT INTO wish_comments (post_id, user_id, role, kind, content, created_at) "
                "VALUES (?, ?, 'system', 'SYSTEM', ?, ?)",
                (post_id, uid, "贴主对关联订单 %s 表示满意，帖子已收录至收录板块。" % order["order_no"], ts),
            )
    except BusinessError as e:
        flash(str(e), "error")
        return redirect(url_for("wish_detail", post_id=post_id))
    log_event("wish_collected", "想吃帖 #%d 满足三条件（关联订单 #%d、已完成、贴主满意）被收录" % (post_id, order_id))
    flash("已确认满意：关联订单 + 已完成 + 贴主满意，帖子已收录至收录板块", "success")
    return redirect(url_for("wish_detail", post_id=post_id))


@app.route("/wishes/<int:post_id>/dissatisfied", methods=["POST"])
def wish_dissatisfied(post_id):
    conn = get_db()
    uid = g.user["id"]
    close_expired_wishes(conn)
    post = load_wish(conn, post_id, uid)
    if post is None:
        abort(404)
    if not post["is_owner"]:
        abort(403)
    try:
        order_id = int((request.form.get("order_id") or "0").strip())
    except ValueError:
        order_id = 0
    if not post["active"]:
        flash("当前帖子状态不可提交反馈", "error")
        return redirect(url_for("wish_detail", post_id=post_id))
    try:
        _check_resolvable_order(conn, post, uid, order_id)
    except BusinessError as e:
        flash(str(e), "error")
        return redirect(url_for("wish_detail", post_id=post_id))
    log_event("wish_dissatisfied", "贴主对订单 #%d 仍不满意，想吃帖 #%d 保留在榜单" % (order_id, post_id))
    flash("已记录：你仍不满意，帖子继续保留在想吃榜，不会被收录", "info")
    return redirect(url_for("wish_detail", post_id=post_id))


@app.route("/wishes/<int:post_id>/reopen", methods=["POST"])
def wish_reopen(post_id):
    conn = get_db()
    uid = g.user["id"]
    close_expired_wishes(conn)
    post = load_wish(conn, post_id, uid)
    if post is None:
        abort(404)
    if not post["is_owner"]:
        abort(403)
    if post["status"] != "COLLECTED":
        flash("只有已收录的帖子可以打回重开", "error")
        return redirect(url_for("wish_detail", post_id=post_id))
    if post["expired"]:
        flash("帖子已超过 30 天有效期，无法打回重开", "error")
        return redirect(url_for("wish_detail", post_id=post_id))
    ts = now_str()
    try:
        with transaction(conn):
            cur = conn.execute(
                "UPDATE wish_posts SET status = 'OPEN', reopen_count = reopen_count + 1, collected_at = NULL, "
                "collected_store_id = NULL, collected_dish_id = NULL, collected_order_id = NULL, updated_at = ? "
                "WHERE id = ? AND status = 'COLLECTED'", (ts, post_id),
            )
            if cur.rowcount != 1:
                raise BusinessError("帖子状态已变化，请刷新后重试")
            conn.execute(
                "UPDATE wish_resolutions SET revoked_at = ? WHERE post_id = ? AND revoked_at IS NULL",
                (ts, post_id),
            )
            conn.execute(
                "INSERT INTO wish_comments (post_id, user_id, role, kind, content, created_at) "
                "VALUES (?, ?, 'system', 'SYSTEM', ?, ?)",
                (post_id, uid, "贴主打回重开（第 %d 次），帖子重新回到想吃榜。" % (post["reopen_count"] + 1), ts),
            )
    except BusinessError as e:
        flash(str(e), "error")
        return redirect(url_for("wish_detail", post_id=post_id))
    log_event("wish_reopened", "想吃帖 #%d 被贴主打回重开（第 %d 次）" % (post_id, post["reopen_count"] + 1))
    flash("帖子已打回重开，重新回到想吃榜（第 %d 次重开）" % (post["reopen_count"] + 1), "success")
    return redirect(url_for("wish_detail", post_id=post_id))


# ---------------------------------------------------------------- 个人中心

@app.route("/profile")
def profile():
    conn = get_db()
    uid = g.user["id"]
    addresses = conn.execute(
        "SELECT a.*, b.name AS building_name, b.zone AS building_zone, b.district AS building_district "
        "FROM addresses a JOIN dorm_buildings b ON b.id = a.building_id WHERE a.user_id = ? "
        "ORDER BY a.is_default DESC, a.id DESC", (uid,)
    ).fetchall()
    buildings = conn.execute("SELECT * FROM dorm_buildings ORDER BY id").fetchall()
    stats = conn.execute(
        "SELECT COUNT(*) AS total, COALESCE(SUM(total_cents), 0) AS spent FROM orders "
        "WHERE user_id = ? AND status NOT IN ('PENDING_PAY', 'CANCELLED')", (uid,)
    ).fetchone()
    wish_stats = conn.execute(
        "SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN status = 'COLLECTED' THEN 1 ELSE 0 END), 0) AS collected "
        "FROM wish_posts WHERE user_id = ?", (uid,)
    ).fetchone()
    return render_template("profile.html", addresses=addresses, buildings=buildings, stats=stats,
                           wish_stats=wish_stats, q="")


@app.route("/addresses/add", methods=["POST"])
def address_add():
    conn = get_db()
    uid = g.user["id"]
    name = (request.form.get("contact_name") or "").strip()
    phone = (request.form.get("phone") or "").strip()
    room = (request.form.get("room") or "").strip().upper()
    building_raw = (request.form.get("building_id") or "").strip()
    if not (1 <= len(name) <= 20):
        flash("收货人姓名需为 1-20 个字符", "error")
        return redirect(url_for("profile") + "#addresses")
    if not PHONE_RE.match(phone):
        flash("请输入正确的 11 位手机号", "error")
        return redirect(url_for("profile") + "#addresses")
    building = None
    if building_raw.isdigit():
        building = conn.execute("SELECT * FROM dorm_buildings WHERE id = ?", (int(building_raw),)).fetchone()
    if building is None:
        flash("请选择在册的宿舍楼", "error")
        return redirect(url_for("profile") + "#addresses")
    if not ROOM_RE.match(room):
        flash("宿舍号需为 2-8 位数字、字母或短横线（如 512、A203）", "error")
        return redirect(url_for("profile") + "#addresses")
    count = conn.execute("SELECT COUNT(*) AS c FROM addresses WHERE user_id = ?", (uid,)).fetchone()["c"]
    if count >= 10:
        flash("最多保存 10 个收货地址", "error")
        return redirect(url_for("profile") + "#addresses")
    is_default = 1 if count == 0 else 0
    conn.execute(
        "INSERT INTO addresses (user_id, contact_name, phone, building_id, room, is_default, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (uid, name, phone, building["id"], room, is_default, now_str()),
    )
    flash("收货地址已添加", "success")
    return redirect(url_for("profile") + "#addresses")


@app.route("/addresses/<int:address_id>/default", methods=["POST"])
def address_default(address_id):
    conn = get_db()
    uid = g.user["id"]
    if conn.execute("SELECT 1 FROM addresses WHERE id = ? AND user_id = ?", (address_id, uid)).fetchone() is None:
        abort(404)
    with transaction(conn):
        conn.execute("UPDATE addresses SET is_default = 0 WHERE user_id = ?", (uid,))
        conn.execute("UPDATE addresses SET is_default = 1 WHERE id = ? AND user_id = ?", (address_id, uid))
    flash("默认地址已更新", "success")
    return redirect(url_for("profile") + "#addresses")


@app.route("/addresses/<int:address_id>/delete", methods=["POST"])
def address_delete(address_id):
    conn = get_db()
    uid = g.user["id"]
    with transaction(conn):
        row = conn.execute("SELECT * FROM addresses WHERE id = ? AND user_id = ?", (address_id, uid)).fetchone()
        if row is None:
            abort(404)
        conn.execute("DELETE FROM addresses WHERE id = ? AND user_id = ?", (address_id, uid))
        if row["is_default"]:
            first = conn.execute("SELECT id FROM addresses WHERE user_id = ? ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
            if first is not None:
                conn.execute("UPDATE addresses SET is_default = 1 WHERE id = ? AND user_id = ?", (first["id"], uid))
    flash("收货地址已删除", "success")
    return redirect(url_for("profile") + "#addresses")


# ---------------------------------------------------------------- 商家后台（管理员）

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if g.user is None or g.user["role"] != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


@app.route("/admin")
@admin_required
def admin_dashboard():
    conn = get_db()
    today = datetime.now().strftime("%Y-%m-%d")
    stats = {
        "today_orders": conn.execute(
            "SELECT COUNT(*) AS c FROM orders WHERE substr(created_at, 1, 10) = ?", (today,)
        ).fetchone()["c"],
        "today_sales": conn.execute(
            "SELECT COALESCE(SUM(total_cents), 0) AS s FROM orders WHERE substr(paid_at, 1, 10) = ? "
            "AND status NOT IN ('PENDING_PAY', 'CANCELLED')", (today,)
        ).fetchone()["s"],
        "total_orders": conn.execute("SELECT COUNT(*) AS c FROM orders").fetchone()["c"],
        "total_sales": conn.execute(
            "SELECT COALESCE(SUM(total_cents), 0) AS s FROM orders WHERE status NOT IN ('PENDING_PAY', 'CANCELLED')"
        ).fetchone()["s"],
        "user_count": conn.execute("SELECT COUNT(*) AS c FROM users WHERE role = 'user'").fetchone()["c"],
        "store_count": conn.execute("SELECT COUNT(*) AS c FROM stores").fetchone()["c"],
        "dish_count": conn.execute("SELECT COUNT(*) AS c FROM dishes WHERE is_active = 1").fetchone()["c"],
        "todo_count": conn.execute("SELECT COUNT(*) AS c FROM orders WHERE status = 'PAID'").fetchone()["c"],
        "delivering_count": conn.execute("SELECT COUNT(*) AS c FROM orders WHERE status = 'DELIVERING'").fetchone()["c"],
    }
    recent = conn.execute(
        "SELECT o.*, u.username, s.name AS store_name FROM orders o JOIN users u ON u.id = o.user_id "
        "JOIN stores s ON s.id = o.store_id ORDER BY o.id DESC LIMIT 8"
    ).fetchall()
    return render_template("admin_dashboard.html", stats=stats, recent=recent, q="")


@app.route("/admin/orders")
@admin_required
def admin_orders():
    conn = get_db()
    status = request.args.get("status", "ALL")
    if status not in STATUS_LABELS:
        status = "ALL"
    sql = ("SELECT o.*, u.username, s.name AS store_name, "
           "(SELECT GROUP_CONCAT(dish_name || ' ×' || quantity, '、') FROM order_items WHERE order_id = o.id) AS items_text "
           "FROM orders o JOIN users u ON u.id = o.user_id JOIN stores s ON s.id = o.store_id WHERE 1 = 1")
    params = []
    if status != "ALL":
        sql += " AND o.status = ?"
        params.append(status)
    sql += " ORDER BY o.id DESC LIMIT 100"
    rows = conn.execute(sql, params).fetchall()
    tabs = [("ALL", "全部")] + list(STATUS_LABELS.items())
    return render_template("admin_orders.html", orders=rows, status=status, tabs=tabs,
                           ADMIN_ACTIONS=ADMIN_ACTIONS, q="")


@app.route("/admin/orders/<int:order_id>/<action>", methods=["POST"])
@admin_required
def admin_order_action(order_id, action):
    if action not in ADMIN_ACTIONS:
        abort(404)
    from_status, to_status, message = ADMIN_ACTIONS[action]
    conn = get_db()
    order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if order is None:
        abort(404)
    with transaction(conn):
        cur = conn.execute(
            "UPDATE orders SET status = ?, updated_at = ? WHERE id = ? AND status = ?",
            (to_status, now_str(), order_id, from_status),
        )
    if cur.rowcount == 1:
        log_event("admin_order_action", "订单 #%d：%s → %s" % (order_id, STATUS_LABELS[from_status], STATUS_LABELS[to_status]))
        flash("订单 %s：%s" % (order["order_no"], message), "success")
    else:
        flash("当前状态不可执行该操作（订单状态可能已变化）", "error")
    return redirect(request.form.get("back") if (request.form.get("back") or "").startswith("/admin") else url_for("admin_orders"))


@app.route("/admin/dishes")
@admin_required
def admin_dishes():
    conn = get_db()
    rows = conn.execute(
        "SELECT d.*, s.name AS store_name FROM dishes d JOIN stores s ON s.id = d.store_id ORDER BY d.store_id, d.id"
    ).fetchall()
    return render_template("admin_dishes.html", dishes=rows, q="")


@app.route("/admin/dishes/<int:dish_id>/toggle", methods=["POST"])
@admin_required
def admin_dish_toggle(dish_id):
    conn = get_db()
    dish = conn.execute("SELECT * FROM dishes WHERE id = ?", (dish_id,)).fetchone()
    if dish is None:
        abort(404)
    new_state = 0 if dish["is_active"] else 1
    conn.execute("UPDATE dishes SET is_active = ? WHERE id = ?", (new_state, dish_id))
    log_event("admin_dish_toggle", "菜品「%s」%s" % (dish["name"], "上架" if new_state else "下架"))
    flash("「%s」已%s" % (dish["name"], "上架" if new_state else "下架"), "success")
    return redirect(url_for("admin_dishes"))


@app.route("/admin/dishes/<int:dish_id>/update", methods=["POST"])
@admin_required
def admin_dish_update(dish_id):
    conn = get_db()
    dish = conn.execute("SELECT * FROM dishes WHERE id = ?", (dish_id,)).fetchone()
    if dish is None:
        abort(404)
    price_cents = parse_price_to_cents(request.form.get("price") or "")
    stock_raw = (request.form.get("stock") or "").strip()
    if price_cents is None:
        flash("价格格式不正确（0.01 - 9999.99，最多两位小数）", "error")
        return redirect(url_for("admin_dishes"))
    if not stock_raw.isdigit() or not (0 <= int(stock_raw) <= 9999):
        flash("库存需为 0-9999 的整数", "error")
        return redirect(url_for("admin_dishes"))
    stock = int(stock_raw)
    conn.execute("UPDATE dishes SET price_cents = ?, stock = ? WHERE id = ?", (price_cents, stock, dish_id))
    log_event("admin_dish_update", "菜品「%s」价格 ¥%s → ¥%s，库存 %d → %d" % (
        dish["name"], fmt_price(dish["price_cents"]), fmt_price(price_cents), dish["stock"], stock))
    flash("「%s」已更新" % dish["name"], "success")
    return redirect(url_for("admin_dishes"))


@app.route("/admin/security")
@admin_required
def admin_security():
    conn = get_db()
    events = conn.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 120").fetchall()
    since = now_str(datetime.now() - timedelta(hours=24))
    rows = conn.execute(
        "SELECT event, COUNT(*) AS c FROM security_events WHERE created_at >= ? GROUP BY event", (since,)
    ).fetchall()
    counts = {r["event"]: r["c"] for r in rows}
    highlights = [
        ("csrf_blocked", "CSRF 拦截"),
        ("login_locked", "暴力破解锁定"),
        ("forbidden_access", "越权访问拦截"),
        ("login_failed", "登录失败（24h）"),
    ]
    return render_template("admin_security.html", events=events, counts=counts,
                           highlights=highlights, q="")


# ---------------------------------------------------------------- 商家版 · 本地区想吃需求

@app.route("/admin/wishes")
@admin_required
def admin_wishes():
    conn = get_db()
    close_expired_wishes(conn)
    uid = g.user["id"]
    my_d = user_district(conn, uid) or db.DISTRICTS[0]
    district = (request.args.get("district") or my_d).strip()
    if district not in db.DISTRICTS:
        district = my_d
    q = clean_text(request.args.get("q"), 30)
    conds, params = ["p.status IN ('OPEN', 'REPLIED')", "p.district = ?"], [district]
    if q:
        conds.append(wish_search_sql(q, params, ["p.dish_name", "p.flavor", "p.detail",
                                                  "p.expected_store", "u.username"])[5:])
    posts = query_wishes(conn, uid, conds, params)
    stats = {
        "total": len(posts),
        "open": sum(1 for p in posts if p["status"] == "OPEN"),
        "replied": sum(1 for p in posts if p["status"] == "REPLIED"),
        "pending": sum(1 for p in posts if p["new_dish_count"] == 0),
    }
    stores = conn.execute("SELECT * FROM stores ORDER BY id").fetchall()
    dish_counts = {}
    for st in stores:
        dish_counts[st["id"]] = conn.execute(
            "SELECT COUNT(*) AS c FROM dishes WHERE store_id = ? AND is_active = 1", (st["id"],)
        ).fetchone()["c"]
    return render_template("admin_wishes.html", posts=posts, district=district, my_district=my_d,
                           q=q, stats=stats, stores=stores, dish_counts=dish_counts)


@app.route("/wishes/<int:post_id>/merchant-new-dish", methods=["POST"])
@admin_required
def wish_merchant_new_dish(post_id):
    conn = get_db()
    uid = g.user["id"]
    close_expired_wishes(conn)
    post = conn.execute("SELECT * FROM wish_posts WHERE id = ?", (post_id,)).fetchone()
    if post is None:
        abort(404)
    store_raw = (request.form.get("store_id") or "").strip()
    dish_raw = (request.form.get("dish_id") or "").strip()
    content = clean_text(request.form.get("content"))
    back = url_for("wish_detail", post_id=post_id)
    if not store_raw.isdigit() or not dish_raw.isdigit():
        flash("请选择要关联的商家与已上架菜品", "error")
        return redirect(back)
    if not (2 <= len(content) <= 160):
        flash("上新留言需为 2-160 个字", "error")
        return redirect(back)
    store = conn.execute("SELECT * FROM stores WHERE id = ?", (int(store_raw),)).fetchone()
    dish = conn.execute("SELECT * FROM dishes WHERE id = ?", (int(dish_raw),)).fetchone()
    if store is None or dish is None:
        flash("商家或菜品不存在", "error")
        return redirect(back)
    if dish["store_id"] != store["id"]:
        flash("只能关联本店菜品，不能关联其他商家的菜品", "error")
        return redirect(back)
    if dish["is_active"] != 1:
        flash("只能关联已上架的菜品，已下架菜品不可用于上新回应", "error")
        return redirect(back)
    if post["status"] not in ("OPEN", "REPLIED"):
        flash("该帖子当前状态不可回应上新（已收录或已关闭）", "error")
        return redirect(back)
    try:
        with transaction(conn):
            conn.execute(
                "INSERT INTO wish_comments (post_id, user_id, role, kind, store_id, dish_id, content, created_at) "
                "VALUES (?, ?, 'merchant', 'NEW_DISH', ?, ?, ?, ?)",
                (post_id, uid, store["id"], dish["id"], content, now_str()),
            )
            if post["status"] == "OPEN":
                conn.execute(
                    "UPDATE wish_posts SET status = 'REPLIED', updated_at = ? WHERE id = ? AND status = 'OPEN'",
                    (now_str(), post_id),
                )
    except sqlite3.IntegrityError:
        flash("本店该菜品已在本帖下留言过上新消息，请勿重复发布", "error")
        return redirect(back)
    log_event("wish_new_dish", "商家「%s」回应想吃帖 #%d：已上新「%s」" % (store["name"], post_id, dish["name"]))
    flash("已留言告知用户：本店已上新「%s」，帖子状态更新为“商家已回应”" % dish["name"], "success")
    return redirect(back)


# ---------------------------------------------------------------- 配送调度（天气 / 骑手运力）

@app.route("/admin/delivery")
@admin_required
def admin_delivery():
    conn = get_db()
    weather = get_weather(conn)
    on_duty, load = rider_snapshot(conn)
    cap_fee, cap_label, ratio = pricing.capacity_fee_cents(on_duty, load)
    riders = conn.execute("SELECT * FROM riders ORDER BY id").fetchall()
    buildings = conn.execute("SELECT * FROM dorm_buildings ORDER BY id").fetchall()
    stores = conn.execute("SELECT * FROM stores ORDER BY id").fetchall()
    matrix = []
    for b in buildings:
        cells = []
        for st in stores:
            cells.append(pricing.quote(st, b, weather, on_duty, load))
        matrix.append({"building": b, "cells": cells})
    weather_options = [(k, pricing.WEATHER_PRESETS[k][0], pricing.WEATHER_PRESETS[k][1])
                       for k in pricing.WEATHER_ORDER]
    return render_template(
        "admin_delivery.html", weather=weather, weather_options=weather_options,
        riders=riders, on_duty=on_duty, load=load, capacity_fee=cap_fee or 0,
        capacity_label=cap_label, load_ratio=ratio, matrix=matrix, stores=stores, q="",
    )


@app.route("/admin/delivery/weather", methods=["POST"])
@admin_required
def admin_weather_update():
    state = (request.form.get("state") or "").strip()
    if state not in pricing.WEATHER_PRESETS:
        flash("天气状态不合法", "error")
        return redirect(url_for("admin_delivery"))
    label, fee = pricing.WEATHER_PRESETS[state]
    conn = get_db()
    conn.execute(
        "INSERT INTO weather_days (day, state, label, surcharge_cents, updated_at) VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(day) DO UPDATE SET state = excluded.state, label = excluded.label, "
        "surcharge_cents = excluded.surcharge_cents, updated_at = excluded.updated_at",
        (today_str(), state, label, fee, now_str()),
    )
    log_event("admin_weather_update", "今日天气调整为 %s，天气附加 ¥%s" % (label, fmt_price(fee)))
    flash("今日天气已更新为「%s」，配送费已按新天气动态重算" % label, "success")
    return redirect(url_for("admin_delivery"))


@app.route("/admin/delivery/riders/<int:rider_id>/toggle", methods=["POST"])
@admin_required
def admin_rider_toggle(rider_id):
    conn = get_db()
    rider = conn.execute("SELECT * FROM riders WHERE id = ?", (rider_id,)).fetchone()
    if rider is None:
        abort(404)
    new_state = 0 if rider["is_on_duty"] else 1
    with transaction(conn):
        conn.execute("UPDATE riders SET is_on_duty = ?, updated_at = ? WHERE id = ?",
                     (new_state, now_str(), rider_id))
        on_duty = conn.execute("SELECT COUNT(*) AS c FROM riders WHERE is_on_duty = 1").fetchone()["c"]
    log_event("admin_rider_toggle", "骑手 %s 变更为%s，当前在岗 %d 人" % (
        rider["name"], "在岗" if new_state else "休息", on_duty))
    flash("%s 已切换为「%s」，当前在岗骑手 %d 人" % (rider["name"], "在岗" if new_state else "休息", on_duty), "success")
    return redirect(url_for("admin_delivery"))


# ---------------------------------------------------------------- 错误处理

@app.errorhandler(403)
def handle_403(e):
    log_event("forbidden_access", "越权访问被拒绝: %s %s" % (request.method, request.path))
    return error_response(403, "您没有权限访问该页面或资源。系统已记录本次访问。")


@app.errorhandler(404)
def handle_404(e):
    return error_response(404, "页面不存在，或您访问的资源不可用。")


@app.errorhandler(405)
def handle_405(e):
    return error_response(405, "不支持的请求方法。")


@app.errorhandler(413)
def handle_413(e):
    return error_response(413, "请求内容过大，已被服务器拒绝。")


@app.errorhandler(429)
def handle_429(e):
    return error_response(429, "操作过于频繁，请稍后再试。")


@app.errorhandler(500)
def handle_500(e):
    # 不向用户暴露堆栈与内部细节，只在服务端日志记录
    app.logger.exception("internal server error")
    return error_response(500, "服务器开小差了，请稍后重试。")


@app.errorhandler(sqlite3.Error)
def handle_db_error(e):
    app.logger.exception("database error")
    return error_response(500, "服务器开小差了，请稍后重试。")


if __name__ == "__main__":
    # 默认只监听本机回环地址；生产环境应使用 gunicorn/waitress + HTTPS 反向代理
    app.run(host="127.0.0.1", port=int(os.environ.get("WD_PORT", "5000")), debug=False, threaded=True)
