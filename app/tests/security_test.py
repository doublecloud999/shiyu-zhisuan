#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""食域智算 · 自动化安全测试脚本（黑盒 HTTP + 少量数据库只读断言）。

用法：
    python security_test.py --base http://127.0.0.1:5000 --db ../waimai.db

覆盖：SQL 注入、XSS、CSRF、水平/垂直越权、暴力破解、弱口令、用户名枚举、
金额篡改、数量越界、库存超卖、重复提交、状态机非法流转、会话固定/重放、
安全响应头、密码存储、方法限制、后台输入校验、超大请求体；
以及宿舍地址合法性、动态配送费篡改（距离/天气/运力）、天气与骑手调度权限；
想吃帖发布去重与 XSS、投票防刷与反对票语义、收录/重开/关联订单越权、
收录三条件闭环与打回重开、商家上新关联本店已上架菜品校验、30 天到期自动关闭、
想吃榜与收录板块的地区筛选/搜索/注入防护。
"""
import argparse
import json
import os
import random
import re
import sqlite3
import string
import sys
import time

import requests

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE = "http://127.0.0.1:5000"
ADMIN_PASSWORD = os.environ.get("WD_ADMIN_PASSWORD", "Admin@2026")


# ----------------------------------------------------------------- 工具

def csrf_of(html):
    m = re.search(r'name="csrf-token" content="([^"]+)"', html or "")
    return m.group(1) if m else None


def status_of(html):
    m = re.search(r'class="status-badge[^"]*">([^<]+)</span>', html or "")
    return m.group(1).strip() if m else None


def yuan(cents):
    return "%.2f" % (cents / 100.0)


class Client:
    def __init__(self, base):
        self.base = base
        self.s = requests.Session()
        self.csrf = None

    def sync(self, r):
        tok = csrf_of(r.text)
        if tok:
            self.csrf = tok

    def get(self, path, **kw):
        kw.setdefault("timeout", 15)
        r = self.s.get(self.base + path, **kw)
        self.sync(r)
        return r

    def post_form(self, path, data=None, token=True, follow=True, headers=None):
        data = dict(data or {})
        if token and self.csrf:
            data["csrf_token"] = self.csrf
        r = self.s.post(self.base + path, data=data, allow_redirects=follow,
                        timeout=20, headers=headers or {})
        if follow:
            self.sync(r)
        return r

    def post_form_raw(self, path, data):
        """不带 CSRF 令牌的原始表单提交，用于验证拦截。"""
        return self.s.post(self.base + path, data=data, allow_redirects=False, timeout=20)

    def post_json(self, path, payload=None, token=True, raw_body=None, headers=None):
        h = {"Content-Type": "application/json"}
        if token and self.csrf:
            h["X-CSRF-Token"] = self.csrf
        h.update(headers or {})
        body = raw_body if raw_body is not None else json.dumps(payload).encode("utf-8")
        r = self.s.post(self.base + path, data=body, headers=h, allow_redirects=False, timeout=20)
        if len(r.content) < 20000:
            self.sync(r)
        return r


class Report:
    def __init__(self):
        self.rows = []

    def add(self, cid, category, name, payload, expected, actual, passed):
        self.rows.append({
            "id": cid, "category": category, "name": name, "payload": payload,
            "expected": expected, "actual": actual, "passed": bool(passed),
        })
        flag = "PASS" if passed else "FAIL"
        print("[%s] %-3s %s | 期望: %s | 实际: %s" % (flag, cid, name, expected, actual))
        return passed


# ----------------------------------------------------------------- 业务辅助

def login(client, username, password):
    client.get("/login")
    r = client.post_form("/login", {"username": username, "password": password}, follow=False)
    if r.status_code == 302:
        client.get("/")
    return r


def register(base, username, phone, password):
    c = Client(base)
    c.get("/login")
    return c.post_form("/register", {"username": username, "phone": phone,
                                     "password": password, "confirm": password}, follow=False)


def make_phone(seed):
    digits = "".join(random.choice(string.digits) for _ in range(9))
    return "13" + str(seed % 10) + digits[:8]


def first_address_id(client):
    html = client.get("/profile").text
    m = re.search(r'/addresses/(\d+)/delete', html)
    return int(m.group(1)) if m else None


def count_orders(client):
    return client.get("/orders").text.count('class="order-card"')


def checkout_key(client):
    html = client.get("/checkout").text
    m = re.search(r'name="idem_key" value="([^"]+)"', html)
    return m.group(1) if m else None


def place_order(client, address_id, remark="", key=None, extra=None):
    key = key or checkout_key(client)
    data = {"address_id": address_id, "remark": remark, "idem_key": key}
    if extra:
        data.update(extra)
    r = client.post_form("/checkout", data, follow=False)
    m = re.search(r"/orders/(\d+)$", r.headers.get("Location", ""))
    return r, key, (int(m.group(1)) if m else None)


def admin_dish_update(admin, dish_id, price_cents, stock):
    return admin.post_form("/admin/dishes/%s/update" % dish_id,
                           {"price": yuan(price_cents), "stock": str(stock)}, follow=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default=BASE)
    parser.add_argument("--db", default=os.path.join(SCRIPT_DIR, "..", "waimai.db"))
    parser.add_argument("--out", default=os.path.join(SCRIPT_DIR, "security_report.json"))
    args = parser.parse_args()

    base = args.base.rstrip("/")
    db_path = os.path.abspath(args.db)
    rep = Report()
    run = "".join(random.choice(string.ascii_lowercase) for _ in range(3)) + str(random.randint(100, 999))
    seed = random.randint(1, 9)
    print("== 食域智算 安全测试 ==  base=%s  run=%s  db=%s" % (base, run, db_path))

    # 只读连接，用于读取测试所需的菜品、库存与哈希断言
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    dorm_id = {r["code"]: r["id"] for r in conn.execute("SELECT id, code FROM dorm_buildings")}
    assert len(dorm_id) >= 8, "缺少宿舍楼种子数据"

    # ---------------- 准备测试账号与数据 ----------------
    user_a, user_b, user_c, user_lock = "a_" + run, "b_" + run, "c_" + run, "lock_" + run
    pwd = "SecTest@2026"
    reg_results = [
        register(base, user_a, make_phone(seed), pwd),
        register(base, user_b, make_phone(seed), pwd),
        register(base, user_c, make_phone(seed), pwd),
    ]
    assert all(r.status_code == 302 for r in reg_results), "测试账号注册失败: %s" % [r.status_code for r in reg_results]

    A, B, C = Client(base), Client(base), Client(base)
    login(A, user_a, pwd)
    login(B, user_b, pwd)
    A.post_form("/addresses/add", {"contact_name": "测试甲", "phone": "13812340001",
                                   "building_id": str(dorm_id["D2"]), "room": "a101"})
    addr_a = first_address_id(A)
    B.post_form("/addresses/add", {"contact_name": "测试乙", "phone": "13812340002",
                                   "building_id": str(dorm_id["D3"]), "room": "B202"})
    addr_b = first_address_id(B)

    admin = Client(base)
    admin_login = login(admin, "admin", ADMIN_PASSWORD)
    admin_ok = admin_login.status_code == 302

    dish_main = conn.execute(
        "SELECT * FROM dishes WHERE is_active = 1 AND stock >= 10 ORDER BY id LIMIT 1").fetchone()
    # 所选菜品单价需不低于该店起送价，保证“库存只有 1 份”是唯一的下单阻碍
    dish_low = conn.execute(
        "SELECT d.* FROM dishes d JOIN stores s ON s.id = d.store_id "
        "WHERE d.is_active = 1 AND d.id != ? AND d.stock BETWEEN 5 AND 40 AND d.price_cents >= s.min_order_cents "
        "ORDER BY d.id DESC LIMIT 1", (dish_main["id"],)).fetchone()
    store_id = dish_main["store_id"]

    # ================================================================
    # S01 SQL 注入绕过登录
    # ================================================================
    try:
        inj = Client(base)
        inj.get("/login")
        payload = "' OR '1'='1' -- "
        r = inj.post_form("/login", {"username": payload, "password": "wrong"}, follow=False)
        after = inj.get("/", allow_redirects=False)
        ok = r.status_code == 401 and after.status_code == 302 and "/login" in after.headers.get("Location", "")
        rep.add("S01", "SQL 注入", "万能密码绕过登录", "username=' OR '1'='1' -- , password=wrong",
                "返回 401 且未建立登录态", "status=%d, 登录后访问首页=%d" % (r.status_code, after.status_code), ok)
    except Exception as e:
        rep.add("S01", "SQL 注入", "万能密码绕过登录", "-", "401", "异常: %s" % e, False)

    # ================================================================
    # S02 搜索注入与 LIKE 通配符转义
    # ================================================================
    try:
        r1 = A.get("/", params={"q": "' OR 1=1 --"})
        r2 = A.get("/", params={"q": "%"})
        ok = (r1.status_code == 200 and "没有找到相关商家" in r1.text
              and r2.status_code == 200 and "没有找到相关商家" in r2.text)
        rep.add("S02", "SQL 注入", "搜索框注入与 LIKE 通配符", "q=' OR 1=1 -- ；q=%",
                "200 且无结果、无报错", "status=%d/%d，两次均显示空结果=%s" % (
                    r1.status_code, r2.status_code, "没有找到相关商家" in r1.text and "没有找到相关商家" in r2.text), ok)
    except Exception as e:
        rep.add("S02", "SQL 注入", "搜索框注入与 LIKE 通配符", "-", "200 无结果", "异常: %s" % e, False)

    # ================================================================
    # S03 反射型 XSS
    # ================================================================
    try:
        payload = "<script>alert(1)</script>"
        r = A.get("/", params={"q": payload})
        ok = payload not in r.text and "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text
        rep.add("S03", "XSS", "搜索词反射型 XSS", "q=<script>alert(1)</script>",
                "原文被 HTML 转义输出", "原始标签出现=%s，转义后出现=%s" % (
                    payload in r.text, "&lt;script&gt;" in r.text), ok)
    except Exception as e:
        rep.add("S03", "XSS", "搜索词反射型 XSS", "-", "转义输出", "异常: %s" % e, False)

    # ================================================================
    # S04 存储型 XSS（评价）+ CSP
    # ================================================================
    o_review = None
    try:
        A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
        r_pay, _, o_review = place_order(A, addr_a, "少辣")
        st_flow = []
        A.post_form("/orders/%d/pay" % o_review, {}, follow=True)
        st_flow.append(status_of(A.get("/orders/%d" % o_review).text))
        if admin_ok:
            admin.post_form("/admin/orders/%d/accept" % o_review, {}, follow=True)
            admin.post_form("/admin/orders/%d/deliver" % o_review, {}, follow=True)
            st_flow.append(status_of(A.get("/orders/%d" % o_review).text))
        A.post_form("/orders/%d/confirm" % o_review, {}, follow=True)
        st_flow.append(status_of(A.get("/orders/%d" % o_review).text))
        xss = "<script>alert('xss')</script><img src=x onerror=alert(1)> 味道不错"
        A.post_form("/orders/%d/review" % o_review, {"rating": "5", "content": xss}, follow=True)
        store_html = A.get("/store/%d" % store_id)
        csp = store_html.headers.get("Content-Security-Policy", "")
        script_src = [d.strip() for d in csp.split(";") if d.strip().startswith("script-src")]
        ok = (xss not in store_html.text and "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in store_html.text
              and script_src == ["script-src 'self'"])
        rep.add("S04", "XSS", "评价内容存储型 XSS + CSP", "评价: <script>alert('xss')</script><img src=x onerror=...>",
                "标签被转义存储输出，CSP script-src 仅 'self'",
                "原始载荷出现=%s，转义后出现=%s，script-src=%s，订单流转=%s" % (
                    xss in store_html.text, "&lt;script&gt;" in store_html.text, script_src, "→".join(st_flow)), ok)
    except Exception as e:
        rep.add("S04", "XSS", "评价内容存储型 XSS + CSP", "-", "转义输出", "异常: %s" % e, False)

    # ================================================================
    # S05 CSRF：JSON 接口缺少/伪造令牌
    # ================================================================
    try:
        r1 = A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1}, token=False)
        r2 = A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1}, token=False,
                         headers={"X-CSRF-Token": "forged-token-123456"})
        ok = r1.status_code == 403 and r2.status_code == 403 and "CSRF" in r1.text
        rep.add("S05", "CSRF", "购物车接口无令牌/伪造令牌", "POST /api/cart/add 无 X-CSRF-Token / 错误令牌",
                "两次均 403 并记录拦截", "无令牌=%d，伪造令牌=%d" % (r1.status_code, r2.status_code), ok)
    except Exception as e:
        rep.add("S05", "CSRF", "购物车接口无令牌/伪造令牌", "-", "403", "异常: %s" % e, False)

    # ================================================================
    # S06 CSRF：结算表单无令牌
    # ================================================================
    try:
        A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
        key6 = checkout_key(A)
        before = count_orders(A)
        r = A.post_form_raw("/checkout", {"address_id": addr_a, "remark": "csrf", "idem_key": key6})
        after = count_orders(A)
        ok = r.status_code == 403 and before == after and "CSRF" in r.text
        rep.add("S06", "CSRF", "结算表单缺少令牌", "POST /checkout 不带 csrf_token",
                "403 且订单数不变", "status=%d，订单数 %d→%d" % (r.status_code, before, after), ok)
        A.post_json("/api/cart/clear", {})
    except Exception as e:
        rep.add("S06", "CSRF", "结算表单缺少令牌", "-", "403", "异常: %s" % e, False)

    # ================================================================
    # S07 未登录访问受保护 API
    # ================================================================
    try:
        anon = Client(base)
        anon.get("/login")
        r = anon.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
        ok = r.status_code == 401
        rep.add("S07", "访问控制", "未登录调用购物车 API", "匿名会话携带合法 CSRF 令牌调用 /api/cart/add",
                "401 未登录", "status=%d, body=%s" % (r.status_code, r.text[:60]), ok)
    except Exception as e:
        rep.add("S07", "访问控制", "未登录调用购物车 API", "-", "401", "异常: %s" % e, False)

    # ================================================================
    # S08 水平越权：读取他人订单
    # ================================================================
    o_idor = None
    try:
        B.post_json("/api/cart/clear", {})
        A.post_json("/api/cart/clear", {})
        A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
        _, _, o_idor = place_order(A, addr_a, "越权测试订单")
        r_other = B.get("/orders/%d" % o_idor)
        r_none = B.get("/orders/999999")
        ok = r_other.status_code == 404 and r_none.status_code == 404 and "越权测试" not in r_other.text
        rep.add("S08", "越权访问", "普通用户读取他人订单（IDOR）", "B 访问 A 的订单 /orders/%s" % o_idor,
                "404，且与不存在订单响应一致", "访问他人订单=%d，访问不存在订单=%d" % (
                    r_other.status_code, r_none.status_code), ok)
    except Exception as e:
        rep.add("S08", "越权访问", "普通用户读取他人订单（IDOR）", "-", "404", "异常: %s" % e, False)

    # ================================================================
    # S09 水平越权：操作他人订单
    # ================================================================
    try:
        r_pay = B.post_form("/orders/%s/pay" % o_idor, {}, follow=False)
        r_cancel = B.post_form("/orders/%s/cancel" % o_idor, {}, follow=False)
        st = status_of(A.get("/orders/%s" % o_idor).text)
        ok = r_pay.status_code == 404 and r_cancel.status_code == 404 and st == "待支付"
        rep.add("S09", "越权访问", "普通用户支付/取消他人订单", "B 对 A 的待支付订单调用 pay、cancel",
                "两次 404，订单仍为待支付", "pay=%d, cancel=%d, 订单状态=%s" % (
                    r_pay.status_code, r_cancel.status_code, st), ok)
    except Exception as e:
        rep.add("S09", "越权访问", "普通用户支付/取消他人订单", "-", "404", "异常: %s" % e, False)

    # ================================================================
    # S10 水平越权：盗用他人收货地址下单
    # ================================================================
    try:
        B.post_json("/api/cart/clear", {})
        B.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
        key10 = checkout_key(B)
        before_b = count_orders(B)
        r = B.post_form("/checkout", {"address_id": addr_a, "remark": "盗用地址", "idem_key": key10}, follow=False)
        loc = r.headers.get("Location", "")
        # 先访问重定向页读取 flash 提示（flash 只能被消费一次），再统计订单数
        page = B.get(loc if loc.startswith("/") else "/checkout")
        after_b = count_orders(B)
        ok = r.status_code == 302 and "/checkout" in loc and before_b == after_b and "收货地址无效" in page.text
        rep.add("S10", "越权访问", "使用他人收货地址下单", "B 结算时提交 A 的 address_id=%s" % addr_a,
                "被拒绝并退回结算页，订单数不变", "Location=%s，订单数 %d→%d，提示=%s" % (
                    loc, before_b, after_b, "收货地址无效" in page.text), ok)
        B.post_json("/api/cart/clear", {})
    except Exception as e:
        rep.add("S10", "越权访问", "使用他人收货地址下单", "-", "拒绝下单", "异常: %s" % e, False)

    # ================================================================
    # S11 垂直越权：普通用户访问商家后台
    # ================================================================
    try:
        r_page = B.get("/admin")
        r_act = B.post_form("/admin/orders/%s/accept" % o_idor, {}, follow=False)
        st = status_of(A.get("/orders/%s" % o_idor).text)
        ok = r_page.status_code == 403 and r_act.status_code == 403 and st == "待支付"
        rep.add("S11", "越权访问", "普通用户访问后台/执行后台操作", "B 请求 /admin 与 /admin/orders/%s/accept" % o_idor,
                "403，订单状态不变", "页面=%d，操作=%d，订单状态=%s" % (
                    r_page.status_code, r_act.status_code, st), ok)
    except Exception as e:
        rep.add("S11", "越权访问", "普通用户访问后台/执行后台操作", "-", "403", "异常: %s" % e, False)

    # ================================================================
    # S12 暴力破解防护（登录限流）
    # ================================================================
    try:
        register(base, user_lock, make_phone(seed + 1), pwd)
        codes = []
        for i in range(5):
            c = Client(base)
            c.get("/login")
            r = c.post_form("/login", {"username": user_lock, "password": "WrongPass%d" % i}, follow=False)
            codes.append(r.status_code)
        c6 = Client(base)
        c6.get("/login")
        r6 = c6.post_form("/login", {"username": user_lock, "password": "WrongPass6"}, follow=False)
        c7 = Client(base)
        c7.get("/login")
        r7 = c7.post_form("/login", {"username": user_lock, "password": pwd}, follow=False)
        ok = codes == [401] * 5 and r6.status_code == 429 and r7.status_code == 429 and "锁定" in r6.text
        rep.add("S12", "认证安全", "连续失败锁定（暴力破解）", "同一账号连续 5 次错误密码，第 6 次错误，第 7 次输入正确密码",
                "前 5 次 401，第 6/7 次 429 锁定", "前 5 次=%s，第 6 次=%d，第 7 次(正确密码)=%d" % (
                    codes, r6.status_code, r7.status_code), ok)
    except Exception as e:
        rep.add("S12", "认证安全", "连续失败锁定（暴力破解）", "-", "429", "异常: %s" % e, False)

    # ================================================================
    # S13 弱口令与手机号校验
    # ================================================================
    try:
        c = Client(base)
        c.get("/login")
        r1 = c.post_form("/register", {"username": "w_" + run, "phone": make_phone(seed + 2),
                                       "password": "abc123", "confirm": "abc123"}, follow=False)
        r2 = c.post_form("/register", {"username": "p_" + run, "phone": "12345",
                                       "password": "Strong@2026", "confirm": "Strong@2026"}, follow=False)
        ok = r1.status_code == 400 and r2.status_code == 400 and "8-64" in r1.text and "手机号" in r2.text
        rep.add("S13", "输入校验", "弱口令与非法手机号注册", "密码=abc123；手机号=12345",
                "均 400 并给出校验提示", "弱口令=%d，非法手机号=%d" % (r1.status_code, r2.status_code), ok)
    except Exception as e:
        rep.add("S13", "输入校验", "弱口令与非法手机号注册", "-", "400", "异常: %s" % e, False)

    # ================================================================
    # S14 用户名枚举防护
    # ================================================================
    try:
        c1, c2 = Client(base), Client(base)
        c1.get("/login")
        c2.get("/login")
        r1 = c1.post_form("/login", {"username": user_a, "password": "WrongPass#1"}, follow=False)
        r2 = c2.post_form("/login", {"username": "no_such_" + run, "password": "WrongPass#1"}, follow=False)
        ok = (r1.status_code == r2.status_code == 401 and "用户名或密码错误" in r1.text
              and "用户名或密码错误" in r2.text and "不存在" not in r2.text)
        rep.add("S14", "认证安全", "用户名枚举", "分别用已存在用户与不存在用户配合错误密码登录",
                "状态码与提示完全一致", "status=%d/%d，提示一致=%s" % (
                    r1.status_code, r2.status_code, "用户名或密码错误" in r1.text and "用户名或密码错误" in r2.text), ok)
    except Exception as e:
        rep.add("S14", "认证安全", "用户名枚举", "-", "401 一致", "异常: %s" % e, False)

    # ================================================================
    # S15 金额篡改：客户端价格/总额被忽略
    # ================================================================
    try:
        A.post_json("/api/cart/clear", {})
        r_cart = A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1,
                                               "price": 1, "price_cents": 1, "total_cents": 1})
        cart_total = r_cart.json().get("total_cents")
        key15 = checkout_key(A)
        r, _, o_tamper = place_order(A, addr_a, "金额篡改测试", key=key15,
                                     extra={"total_cents": 1, "items_amount_cents": 1, "delivery_fee_cents": 0,
                                            "distance_m": 0, "base_cents": 0})
        detail = A.get("/orders/%s" % o_tamper).text if o_tamper else ""
        orow = conn.execute("SELECT * FROM orders WHERE id = ?", (o_tamper,)).fetchone() if o_tamper else None
        # 服务端按 起步价 + 距离费 + 天气附加 + 运力附加 重算；addr_a 在 2 号宿舍楼（>200 米），距离费必大于 0
        store_base = conn.execute("SELECT delivery_fee_cents FROM stores WHERE id = ?",
                                  (dish_main["store_id"],)).fetchone()["delivery_fee_cents"]
        fee_db = orow["delivery_fee_cents"] if orow else 0
        expect_total = "¥" + yuan(dish_main["price_cents"] + fee_db)
        ok = (cart_total == dish_main["price_cents"] and o_tamper is not None and orow is not None
              and fee_db > store_base and orow["total_cents"] == dish_main["price_cents"] + fee_db
              and expect_total in detail and "¥0.01" not in detail
              and "配送费（%d 米）" % orow["distance_m"] in detail and orow["distance_m"] > 200)
        rep.add("S15", "业务逻辑", "篡改单价/配送费/订单总额", "提交 price=1、total_cents=1、delivery_fee_cents=0、distance_m=0",
                "服务端按数据库价格与动态配送费重算，距离费 > 0，合计 %s" % expect_total,
                "小计=%s 分，订单 #%s 配送费=%s 分（起步价 %s 分），距离 %s 米，合计 %s 出现=%s，含 ¥0.01=%s" % (
                    cart_total, o_tamper, fee_db, store_base,
                    orow["distance_m"] if orow else "-", expect_total, expect_total in detail, "¥0.01" in detail), ok)
    except Exception as e:
        rep.add("S15", "业务逻辑", "篡改单价/配送费/订单总额", "-", "服务端重算", "异常: %s" % e, False)

    # ================================================================
    # S16 数量参数越界与库存上限
    # ================================================================
    try:
        A.post_json("/api/cart/clear", {})
        r1 = A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": -1})
        r2 = A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 99})
        r3 = A.post_json("/api/cart/add", {"dish_id": str(dish_main["id"]), "delta": 1})
        r4 = A.post_json("/api/cart/add", raw_body=b"{not-json",
                         headers={"Content-Type": "application/json"})
        stock = dish_low["stock"]
        ok_count, last = 0, None
        for _ in range(stock + 1):
            last = A.post_json("/api/cart/add", {"dish_id": dish_low["id"], "delta": 1})
            if last.status_code == 200:
                ok_count += 1
        ok = (r1.status_code == 400 and r2.status_code == 400 and r3.status_code == 400
              and r4.status_code == 400 and ok_count == stock and last.status_code == 400
              and "库存不足" in last.text)
        rep.add("S16", "输入校验", "非法数量/类型/畸形 JSON/超出库存", "delta=-1、delta=99、dish_id=\"1\"、畸形 JSON、连续加购至库存上限",
                "前三者与畸形 JSON 均 400；加购次数不超过库存 %d" % stock,
                "状态=%d/%d/%d/%d，成功加购 %d 次，越界请求=%d(%s)" % (
                    r1.status_code, r2.status_code, r3.status_code, r4.status_code,
                    ok_count, last.status_code, "库存不足" in last.text), ok)
        A.post_json("/api/cart/clear", {})
    except Exception as e:
        rep.add("S16", "输入校验", "非法数量/类型/畸形 JSON/超出库存", "-", "400", "异常: %s" % e, False)

    # ================================================================
    # S17 库存并发/超卖防护（条件扣减）
    # ================================================================
    try:
        ok = False
        if not admin_ok:
            rep.add("S17", "业务逻辑", "并发下单超卖防护", "-", "仅一人下单成功", "管理员账号不可用，跳过", False)
        else:
            A.post_json("/api/cart/clear", {})
            B.post_json("/api/cart/clear", {})
            orig_stock, orig_price = dish_low["stock"], dish_low["price_cents"]
            admin_dish_update(admin, dish_low["id"], orig_price, 1)
            r_a_cart = A.post_json("/api/cart/add", {"dish_id": dish_low["id"], "delta": 1})
            r_b_cart = B.post_json("/api/cart/add", {"dish_id": dish_low["id"], "delta": 1})
            _, _, o_a = place_order(A, addr_a, "抢占最后一份")
            before_b = count_orders(B)
            r_b, _, o_b = place_order(B, addr_b, "抢购第二份")
            # 失败后重定向回结算页并带出提示；跟随重定向读取 flash 文案
            page_b = B.get("/checkout")
            after_b = count_orders(B)
            stock_after = conn.execute("SELECT stock FROM dishes WHERE id = ?", (dish_low["id"],)).fetchone()["stock"]
            admin_dish_update(admin, dish_low["id"], orig_price, orig_stock)
            ok = (r_a_cart.status_code == 200 and r_b_cart.status_code == 200 and o_a is not None and o_b is None
                  and "库存不足" in page_b.text and before_b == after_b and stock_after == 0)
            rep.add("S17", "业务逻辑", "两人抢购最后一份（超卖防护）", "管理员将库存改为 1，A、B 同时加购后依次下单",
                    "仅 A 下单成功，B 提示库存不足且订单数不变，库存变为 0",
                    "加购=%d/%d，A 订单=%s，B 订单=%s，B 提示库存不足=%s，B 订单数 %d→%d，剩余库存=%s" % (
                        r_a_cart.status_code, r_b_cart.status_code, o_a, o_b,
                        "库存不足" in page_b.text, before_b, after_b, stock_after), ok)
    except Exception as e:
        rep.add("S17", "业务逻辑", "两人抢购最后一份（超卖防护）", "-", "仅一人成功", "异常: %s" % e, False)

    # ================================================================
    # S18 重复提交幂等
    # ================================================================
    try:
        B.post_json("/api/cart/clear", {})
        B.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
        key18 = checkout_key(B)
        before = count_orders(B)
        r1 = B.post_form("/checkout", {"address_id": first_address_id(B), "remark": "幂等测试", "idem_key": key18}, follow=False)
        r2 = B.post_form("/checkout", {"address_id": first_address_id(B), "remark": "幂等测试", "idem_key": key18}, follow=False)
        after = count_orders(B)
        loc1, loc2 = r1.headers.get("Location", ""), r2.headers.get("Location", "")
        ok = (r1.status_code == 302 and r2.status_code == 302 and loc1 == loc2 and loc1.startswith("/orders/")
              and after == before + 1)
        rep.add("S18", "业务逻辑", "同一结算请求重复提交（幂等）", "相同 idem_key 连续提交两次 /checkout",
                "跳转到同一订单，订单数只 +1", "Location1=%s，Location2=%s，订单数 %d→%d" % (
                    loc1, loc2, before, after), ok)
    except Exception as e:
        rep.add("S18", "业务逻辑", "同一结算请求重复提交（幂等）", "-", "同一订单", "异常: %s" % e, False)

    # ================================================================
    # S19 状态机非法流转
    # ================================================================
    try:
        steps = []
        # A 的待支付订单 o_idor：未支付时确认收货应被拒绝
        A.post_form("/orders/%s/confirm" % o_idor, {}, follow=True)
        steps.append(("未支付确认收货", status_of(A.get("/orders/%s" % o_idor).text)))
        # 支付 → 待接单
        A.post_form("/orders/%s/pay" % o_idor, {}, follow=True)
        steps.append(("支付后", status_of(A.get("/orders/%s" % o_idor).text)))
        # 重复支付应被拒绝
        page = A.post_form("/orders/%s/pay" % o_idor, {}, follow=True).text
        dup_pay_msg = "当前订单状态不支持支付" in page
        steps.append(("重复支付", status_of(A.get("/orders/%s" % o_idor).text)))
        if admin_ok:
            admin.post_form("/admin/orders/%s/accept" % o_idor, {}, follow=True)
            steps.append(("商家接单后", status_of(A.get("/orders/%s" % o_idor).text)))
            page = admin.post_form("/admin/orders/%s/accept" % o_idor, {}, follow=True).text
            dup_accept_msg = "当前状态不可执行该操作" in page
            steps.append(("重复接单", status_of(A.get("/orders/%s" % o_idor).text)))
        else:
            dup_accept_msg = False
        page = A.post_form("/orders/%s/cancel" % o_idor, {}, follow=True).text
        cancel_msg = "无法取消" in page
        steps.append(("接单后用户取消", status_of(A.get("/orders/%s" % o_idor).text)))
        page = A.post_form("/orders/%s/confirm" % o_idor, {}, follow=True).text
        confirm_msg = "无法确认收货" in page
        steps.append(("未配送确认收货", status_of(A.get("/orders/%s" % o_idor).text)))
        statuses = [s for _, s in steps]
        expected = ["待支付", "待接单", "待接单", "备餐中", "备餐中", "备餐中", "备餐中"]
        ok = statuses == expected and dup_pay_msg and dup_accept_msg and cancel_msg and confirm_msg
        rep.add("S19", "业务逻辑", "订单状态机非法流转", "未支付确认收货、重复支付、重复接单、接单后取消、未配送确认收货",
                "全部被拒绝，状态依次为 %s" % "→".join(["待支付", "待接单", "备餐中"]),
                "实际=%s；重复支付提示=%s，重复接单提示=%s，取消提示=%s，确认提示=%s" % (
                    "→".join(statuses), dup_pay_msg, dup_accept_msg, cancel_msg, confirm_msg), ok)
    except Exception as e:
        rep.add("S19", "业务逻辑", "订单状态机非法流转", "-", "非法流转被拒", "异常: %s" % e, False)

    # ================================================================
    # S20 会话安全：Cookie 属性、会话轮换、退出后旧 Cookie 失效
    # ================================================================
    try:
        c1 = Client(base)
        c1.get("/login")
        old_cookie = c1.s.cookies.get_dict().get("campus_waimai_session")
        r_login = c1.post_form("/login", {"username": user_c, "password": pwd}, follow=False)
        set_cookie = r_login.headers.get("Set-Cookie", "")
        new_cookie = c1.s.cookies.get_dict().get("campus_waimai_session")
        c1.get("/")
        stolen = requests.Session()
        for k, v in c1.s.cookies.get_dict().items():
            stolen.cookies.set(k, v)
        before_logout = stolen.get(base + "/orders", allow_redirects=False, timeout=15).status_code
        c1.post_form("/logout", {}, follow=False)
        after_logout = stolen.get(base + "/orders", allow_redirects=False, timeout=15)
        attrs_ok = ("HttpOnly" in set_cookie) and ("SameSite=Lax" in set_cookie or "samesite=Lax" in set_cookie)
        ok = (r_login.status_code == 302 and old_cookie and new_cookie and old_cookie != new_cookie and attrs_ok
              and before_logout == 200 and after_logout.status_code == 302 and "/login" in after_logout.headers.get("Location", ""))
        rep.add("S20", "会话安全", "Cookie 属性、会话轮换与退出失效", "登录前后对比 Cookie；复制登录 Cookie 并在退出后重放",
                "HttpOnly + SameSite=Lax；登录后会话值改变；退出后旧 Cookie 302 跳转登录页",
                "属性=%s，Cookie 变化=%s，退出前重放=%d，退出后重放=%d→%s" % (
                    attrs_ok, old_cookie != new_cookie, before_logout, after_logout.status_code,
                    after_logout.headers.get("Location", "")), ok)
    except Exception as e:
        rep.add("S20", "会话安全", "Cookie 属性、会话轮换与退出失效", "-", "旧 Cookie 失效", "异常: %s" % e, False)

    # ================================================================
    # S21 安全响应头
    # ================================================================
    try:
        r = requests.get(base + "/login", timeout=15)
        h = r.headers
        csp = h.get("Content-Security-Policy", "")
        ok = ("script-src 'self'" in csp and "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
              and h.get("X-Frame-Options") == "DENY" and h.get("X-Content-Type-Options") == "nosniff"
              and "Referrer-Policy" in h and "Permissions-Policy" in h)
        rep.add("S21", "安全配置", "安全响应头", "GET /login 检查响应头",
                "CSP（script-src 'self'）、X-Frame-Options、nosniff、Referrer-Policy、Permissions-Policy",
                "X-Frame-Options=%s，nosniff=%s，CSP=%s" % (
                    h.get("X-Frame-Options"), h.get("X-Content-Type-Options"), "完整" if ok else csp[:60]), ok)
    except Exception as e:
        rep.add("S21", "安全配置", "安全响应头", "-", "完整", "异常: %s" % e, False)

    # ================================================================
    # S22 密码哈希存储
    # ================================================================
    try:
        row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (user_a,)).fetchone()
        hsh = row["password_hash"] if row else ""
        ok = hsh.startswith("scrypt:") and pwd not in hsh and len(hsh) > 60
        rep.add("S22", "数据安全", "密码哈希存储", "查询测试用户 password_hash 字段",
                "scrypt 加盐哈希，不含明文", "算法=%s，长度=%d，包含明文=%s" % (
                    hsh.split("$")[0].split(":")[0] if hsh else "-", len(hsh), pwd in hsh), ok)
    except Exception as e:
        rep.add("S22", "数据安全", "密码哈希存储", "-", "scrypt 哈希", "异常: %s" % e, False)

    # ================================================================
    # S23 HTTP 方法限制与后台输入校验
    # ================================================================
    try:
        r_get = A.get("/orders/%s/pay" % o_idor)
        before_price = conn.execute("SELECT price_cents FROM dishes WHERE id = ?", (dish_low["id"],)).fetchone()["price_cents"]
        r_bad = admin.post_form("/admin/dishes/%s/update" % dish_low["id"], {"price": "abc", "stock": "5"}, follow=True) if admin_ok else None
        after_price = conn.execute("SELECT price_cents FROM dishes WHERE id = ?", (dish_low["id"],)).fetchone()["price_cents"]
        ok = (r_get.status_code == 405 and r_bad is not None and "价格格式不正确" in r_bad.text
              and before_price == after_price)
        rep.add("S23", "输入校验", "GET 触发写操作 / 后台非法价格", "GET /orders/<id>/pay；管理员提交 price=abc",
                "405 Method Not Allowed；提示价格格式错误且价格不变",
                "GET 支付=%d，非法价格提示=%s，价格 %s→%s" % (
                    r_get.status_code, r_bad is not None and "价格格式不正确" in r_bad.text,
                    yuan(before_price), yuan(after_price)), ok)
    except Exception as e:
        rep.add("S23", "输入校验", "GET 触发写操作 / 后台非法价格", "-", "405 + 提示", "异常: %s" % e, False)

    # ================================================================
    # S24 超大请求体拒绝
    # ================================================================
    try:
        big = b'{"dish_id":1,"pad":"' + b"a" * 70000 + b'"}'
        r = A.post_json("/api/cart/add", raw_body=big, headers={"Content-Type": "application/json"})
        ok = r.status_code == 413
        rep.add("S24", "资源保护", "超大请求体拒绝", "向 /api/cart/add 提交约 70KB JSON（限制 64KB）",
                "413 Payload Too Large", "status=%d" % r.status_code, ok)
    except Exception as e:
        rep.add("S24", "资源保护", "超大请求体拒绝", "-", "413", "异常: %s" % e, False)

    # ================================================================
    # S25 宿舍地址合法性与配送费参数篡改
    # ================================================================
    try:
        login(C, user_c, pwd)
        C.post_json("/api/cart/clear", {})
        before_cnt = conn.execute("SELECT COUNT(*) AS c FROM addresses WHERE user_id = (SELECT id FROM users WHERE username = ?)",
                                  (user_c,)).fetchone()["c"]
        r_bad_building = C.post_form("/addresses/add", {"contact_name": "测试丙", "phone": "13812340003",
                                                        "building_id": "999", "room": "101"}, follow=True)
        r_bad_room = C.post_form("/addresses/add", {"contact_name": "测试丙", "phone": "13812340003",
                                                    "building_id": str(dorm_id["D8"]), "room": "<script>"}, follow=True)
        mid_cnt = conn.execute("SELECT COUNT(*) AS c FROM addresses WHERE user_id = (SELECT id FROM users WHERE username = ?)",
                               (user_c,)).fetchone()["c"]
        r_good = C.post_form("/addresses/add", {"contact_name": "测试丙", "phone": "13812340003",
                                                "building_id": str(dorm_id["D8"]), "room": "a808"}, follow=True)
        after_cnt = conn.execute("SELECT COUNT(*) AS c FROM addresses WHERE user_id = (SELECT id FROM users WHERE username = ?)",
                                 (user_c,)).fetchone()["c"]
        addr_c = first_address_id(C)
        # 先记录正常报价，再提交被篡改的配送费字段
        C.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
        page_c = C.get("/store/%d" % store_id).text
        m_fee = re.search(r'到 [^<]+ 室 配送 ¥([0-9.]+)', page_c)
        shown_fee = int(round(float(m_fee.group(1)) * 100)) if m_fee else -1
        key25 = checkout_key(C)
        _, _, o_c = place_order(C, addr_c, "地址与配送费篡改",
                                key=key25, extra={"delivery_fee_cents": 0, "distance_m": 1, "fee": 0, "total_cents": 1})
        oc = conn.execute("SELECT * FROM orders WHERE id = ?", (o_c,)).fetchone() if o_c else None
        ok = ("请选择在册的宿舍楼" in r_bad_building.text and "宿舍号需为" in r_bad_room.text
              and mid_cnt == before_cnt and "已添加" in r_good.text and after_cnt == before_cnt + 1
              and oc is not None and oc["distance_m"] > 400 and oc["delivery_fee_cents"] == shown_fee
              and oc["delivery_fee_cents"] > 0 and oc["total_cents"] == oc["items_amount_cents"] + oc["delivery_fee_cents"])
        rep.add("S25", "输入校验", "宿舍地址合法性 + 配送费篡改", "building_id=999；room=<script>；下单时提交 delivery_fee_cents=0、distance_m=1",
                "非法宿舍楼/宿舍号被拒；订单按 8 号宿舍楼实际距离（>400 米）重算配送费，与页面报价一致",
                "非法楼提示=%s，非法宿舍号提示=%s，地址数 %d→%d→%d，8 号楼订单距离=%s 米，配送费=%s 分（页面报价 %s 分）" % (
                    "请选择在册的宿舍楼" in r_bad_building.text, "宿舍号需为" in r_bad_room.text,
                    before_cnt, mid_cnt, after_cnt, oc["distance_m"] if oc else "-",
                    oc["delivery_fee_cents"] if oc else "-", shown_fee), ok)
    except Exception as e:
        rep.add("S25", "输入校验", "宿舍地址合法性 + 配送费篡改", "-", "非法地址被拒、配送费重算", "异常: %s" % e, False)

    # ================================================================
    # S26 动态配送费：天气状态联动 + 非管理员无权调整
    # ================================================================
    try:
        ok = False
        if not admin_ok:
            rep.add("S26", "业务逻辑", "天气状态联动配送费", "-", "晴天→大雨 +¥2.00", "管理员账号不可用，跳过", False)
        else:
            def store_fee(client):
                html = client.get("/store/%d" % store_id).text
                m = re.search(r'到 [^<]+ 室 配送 ¥([0-9.]+)', html)
                return int(round(float(m.group(1)) * 100)) if m else None
            admin.post_form("/admin/delivery/weather", {"state": "sunny"}, follow=True)
            fee_sunny = store_fee(A)
            r_rain = admin.post_form("/admin/delivery/weather", {"state": "heavy_rain"}, follow=True)
            fee_rain = store_fee(A)
            r_forged = admin.post_form("/admin/delivery/weather", {"state": "typhoon"}, follow=True)
            fee_forged = store_fee(A)
            r_noauth = B.post_form("/admin/delivery/weather", {"state": "snow"}, follow=False)
            r_noauth2 = B.post_form("/admin/delivery/riders/1/toggle", {}, follow=False)
            admin.post_form("/admin/delivery/weather", {"state": "sunny"}, follow=True)
            fee_back = store_fee(A)
            ok = (fee_sunny is not None and fee_rain == fee_sunny + 200 and fee_forged == fee_rain
                  and "天气状态不合法" in r_forged.text and r_noauth.status_code == 403 and r_noauth2.status_code == 403
                  and fee_back == fee_sunny and "已更新为" in r_rain.text)
            rep.add("S26", "业务逻辑", "天气状态联动动态配送费", "管理员依次设 晴→大雨→非法值 typhoon；普通用户 B 直接 POST 天气/骑手接口",
                    "大雨较晴 +200 分；非法值被拒且费用不变；普通用户 403",
                    "晴天=%s 分，大雨=%s 分，非法值后=%s 分，恢复晴天=%s 分，非法值提示=%s，B 调用天气=%d，B 调用骑手=%d" % (
                        fee_sunny, fee_rain, fee_forged, fee_back, "天气状态不合法" in r_forged.text,
                        r_noauth.status_code, r_noauth2.status_code), ok)
    except Exception as e:
        rep.add("S26", "业务逻辑", "天气状态联动动态配送费", "-", "天气附加随天气变化", "异常: %s" % e, False)

    # ================================================================
    # S27 动态配送费：骑手运力联动 + 无在岗骑手时拒单
    # ================================================================
    try:
        ok = False
        if not admin_ok:
            rep.add("S27", "业务逻辑", "骑手运力联动与无骑手拒单", "-", "运力附加随负载变化；0 在岗拒单", "管理员账号不可用，跳过", False)
        else:
            riders = conn.execute("SELECT id, is_on_duty FROM riders ORDER BY id").fetchall()
            def set_rider(rid, want):
                cur = conn.execute("SELECT is_on_duty FROM riders WHERE id = ?", (rid,)).fetchone()["is_on_duty"]
                if cur != want:
                    admin.post_form("/admin/delivery/riders/%d/toggle" % rid, {}, follow=True)

            def store_fee():
                html = A.get("/store/%d" % store_id).text
                m = re.search(r'到 [^<]+ 室 配送 ¥([0-9.]+)', html)
                return int(round(float(m.group(1)) * 100)) if m else None

            try:
                for r in riders:
                    set_rider(r["id"], 1)
                fee_all_on = store_fee()
                load = conn.execute("SELECT COUNT(*) AS c FROM orders WHERE status IN ('PAID','ACCEPTED','DELIVERING')").fetchone()["c"]
                # 若当前待配送订单不足 2 单，先补下并支付到 2 单，保证 1 人在岗时负载比达到 2.0（触发 ¥1.00 运力附加）
                while load < 2:
                    A.post_json("/api/cart/clear", {})
                    A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
                    _, _, o_top = place_order(A, addr_a, "提升配送负载")
                    if o_top is None:
                        break
                    A.post_form("/orders/%s/pay" % o_top, {}, follow=True)
                    load = conn.execute("SELECT COUNT(*) AS c FROM orders WHERE status IN ('PAID','ACCEPTED','DELIVERING')").fetchone()["c"]
                # 只保留 1 名在岗骑手，制造运力紧张
                for r in riders[1:]:
                    set_rider(r["id"], 0)
                set_rider(riders[0]["id"], 1)
                fee_one = store_fee()
                ratio = load / 1.0
                expect_cap = 0 if ratio <= 1 else 100 if ratio <= 2 else 200 if ratio <= 3 else 300
                # 全部骑手休息：应停止接单
                set_rider(riders[0]["id"], 0)
                A.post_json("/api/cart/clear", {})
                A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
                before_orders = count_orders(A)
                _, _, o_blocked = place_order(A, addr_a, "无骑手测试")
                page_block = A.get("/checkout").text
                after_orders = count_orders(A)
                err_show = admin.post_form("/admin/delivery/riders/999/toggle", {}, follow=False).status_code
                ok = (fee_all_on is not None and fee_one == fee_all_on + expect_cap
                      and o_blocked is None and before_orders == after_orders
                      and "当前暂无在岗骑手" in page_block and err_show == 404)
                rep.add("S27", "业务逻辑", "骑手运力联动与无骑手拒单", "全部在岗→仅 1 人在岗→全部休息，分别读取配送费并尝试下单",
                        "仅 1 人在岗时按负载比加收运力附加；0 人时拒绝下单并提示，订单数不变",
                        "全员在岗=%s 分，1 人在岗=%s 分，待配送=%d 单，预期运力附加=%d 分，0 人下单订单=%s，提示=%s，订单数 %d→%d，不存在骑手 toggle=%d" % (
                            fee_all_on, fee_one, load, expect_cap, o_blocked, "当前暂无在岗骑手" in page_block,
                            before_orders, after_orders, err_show), ok)
            finally:
                for r in riders:
                    set_rider(r["id"], 1)
    except Exception as e:
        rep.add("S27", "业务逻辑", "骑手运力联动与无骑手拒单", "-", "运力附加与拒单", "异常: %s" % e, False)

    # ================================================================
    # S28 想吃帖发布：输入校验、存储型 XSS 与每日同区同菜去重
    # ================================================================
    try:
        A.get("/wishes/new")
        r_short = A.post_form("/wishes/new", {"dish_name": "x", "district": "云城区"}, follow=True)
        xss_dish = "<script>alert(1)</script>"
        r_xss = A.post_form("/wishes/new", {"dish_name": xss_dish, "district": "云城区", "flavor": "无"}, follow=True)
        dup_dish = "每日去重菜" + run
        r_dup1 = A.post_form("/wishes/new", {"dish_name": dup_dish, "district": "云城区", "flavor": "微辣"}, follow=True)
        r_dup2 = A.post_form("/wishes/new", {"dish_name": " " + dup_dish + " ", "district": "云城区", "flavor": "变态辣"}, follow=True)
        search = A.get("/wishes", params={"scope": "all", "q": "script"})
        xss_cnt = conn.execute("SELECT COUNT(*) AS c FROM wish_posts WHERE dish_name = ?", (xss_dish,)).fetchone()["c"]
        dup_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM wish_posts WHERE dish_key = ? AND user_id = (SELECT id FROM users WHERE username = ?)",
            ("每日去重菜" + run, user_a)).fetchone()["c"]
        ok = ("2-30" in r_short.text and xss_cnt == 1 and xss_dish not in search.text
              and "&lt;script&gt;alert(1)&lt;/script&gt;" in search.text
              and "发布成功" in r_dup1.text and "每天只能发布一次" in r_dup2.text and dup_cnt == 1)
        rep.add("S28", "输入校验", "想吃帖发布校验、XSS 与每日去重", "dish_name=x；dish_name=<script>alert(1)</script>；同区同菜连续发布两次（含空格变体）",
                "过短菜名被拒；脚本标签被转义输出；同一用户同一天同一地区同一道菜仅 1 条",
                "短名校验=%s，XSS 原样出现=%s，转义后出现=%s，首次发布成功=%s，重复提示=%s，去重后条数=%d" % (
                    "2-30" in r_short.text, xss_dish in search.text, "&lt;script&gt;" in search.text,
                    "发布成功" in r_dup1.text, "每天只能发布一次" in r_dup2.text, dup_cnt), ok)
    except Exception as e:
        rep.add("S28", "输入校验", "想吃帖发布校验、XSS 与每日去重", "-", "校验与去重生效", "异常: %s" % e, False)

    # ================================================================
    # S29 想吃帖投票：一人一票、贴主不可投票、反对只降热度不隐藏
    # ================================================================
    try:
        vote_dish = "投票测试菜" + run
        A.get("/wishes/new")
        A.post_form("/wishes/new", {"dish_name": vote_dish, "district": "云城区", "flavor": "测试"}, follow=True)
        pid = conn.execute("SELECT id FROM wish_posts WHERE dish_name = ? ORDER BY id DESC LIMIT 1", (vote_dish,)).fetchone()["id"]
        B.get("/wishes/%d" % pid)
        B.post_form("/wishes/%d/vote" % pid, {"value": "1"}, follow=True)
        up1 = conn.execute("SELECT COUNT(*) AS c FROM wish_votes WHERE post_id = ? AND value = 1", (pid,)).fetchone()["c"]
        B.post_form("/wishes/%d/vote" % pid, {"value": "1"}, follow=True)
        up0 = conn.execute("SELECT COUNT(*) AS c FROM wish_votes WHERE post_id = ? AND value = 1", (pid,)).fetchone()["c"]
        B.post_form("/wishes/%d/vote" % pid, {"value": "-1"}, follow=True)
        down1 = conn.execute("SELECT COUNT(*) AS c FROM wish_votes WHERE post_id = ? AND value = -1", (pid,)).fetchone()["c"]
        r_forged = B.post_form("/wishes/%d/vote" % pid, {"value": "9"}, follow=True)
        A.get("/wishes/%d" % pid)
        r_owner = A.post_form("/wishes/%d/vote" % pid, {"value": "1"}, follow=True)
        owner_votes = conn.execute(
            "SELECT COUNT(*) AS c FROM wish_votes WHERE post_id = ? AND user_id = (SELECT id FROM users WHERE username = ?)",
            (pid, user_a)).fetchone()["c"]
        board = A.get("/wishes", params={"scope": "all", "q": vote_dish}).text
        m_heat = re.search(r'🔥 热度 <strong>(-?\d+)</strong>', board)
        heat = int(m_heat.group(1)) if m_heat else None
        ok = (up1 == 1 and up0 == 0 and down1 == 1 and owner_votes == 0 and heat == -1
              and "投票参数不合法" in r_forged.text and "不能给自己的想吃帖投票" in r_owner.text
              and vote_dish in board)
        rep.add("S29", "业务逻辑", "想吃帖投票、防刷票与反对票语义", "B 赞同→再点取消→反对；伪造 value=9；贴主 A 给自己投票",
                "同一用户一帖一票可取消；伪造值被拒；贴主不可投票；1 张反对票后热度=-1 且帖子仍显示（不隐藏）",
                "赞同票数 1→%d→%d，反对票=%d，贴主投票数=%d，伪造提示=%s，贴主投票提示=%s，热度=%s，帖子仍显示=%s" % (
                    up1, up0, down1, owner_votes, "投票参数不合法" in r_forged.text,
                    "不能给自己的想吃帖投票" in r_owner.text, heat, vote_dish in board), ok)
    except Exception as e:
        rep.add("S29", "业务逻辑", "想吃帖投票、防刷票与反对票语义", "-", "一帖一票且反对不隐藏", "异常: %s" % e, False)

    # ================================================================
    # S30 想吃帖越权：非贴主不可收录/反馈/重开，不可关联他人帖子下单
    # ================================================================
    try:
        pid = conn.execute("SELECT id FROM wish_posts WHERE dish_name = ? ORDER BY id DESC LIMIT 1", (vote_dish,)).fetchone()["id"]
        B.get("/wishes/%d" % pid)
        r1 = B.post_form("/wishes/%d/satisfy" % pid, {"order_id": "1"}, follow=False)
        r2 = B.post_form("/wishes/%d/dissatisfied" % pid, {"order_id": "1"}, follow=False)
        r3 = B.post_form("/wishes/%d/reopen" % pid, {}, follow=False)
        B.post_json("/api/cart/clear", {})
        B.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
        before_orders = count_orders(B)
        r_bad_link, _, o_bad = place_order(B, addr_b, "越权关联他人想吃帖", extra={"wish_post_id": str(pid)})
        page_after = B.get("/checkout").text
        after_orders = count_orders(B)
        A.get("/wishes/%d" % pid)
        r_reopen_open = A.post_form("/wishes/%d/reopen" % pid, {}, follow=True)
        st = conn.execute("SELECT status FROM wish_posts WHERE id = ?", (pid,)).fetchone()["status"]
        B.post_json("/api/cart/clear", {})
        ok = (r1.status_code == 403 and r2.status_code == 403 and r3.status_code == 403
              and o_bad is None and before_orders == after_orders
              and "不属于当前用户" in page_after
              and "只有已收录的帖子可以打回重开" in r_reopen_open.text and st == "OPEN")
        rep.add("S30", "越权", "想吃帖收录/重开/关联订单越权", "B 对 A 的帖子 POST satisfy/dissatisfied/reopen；B 结算时传入 A 的 wish_post_id",
                "三接口均 403；订单数不变且提示帖子不属于当前用户；贴主对未收录帖子重开被业务拒绝",
                "越权状态=%d/%d/%d，越权下单订单=%s，订单数 %d→%d，关联提示=%s，重开提示=%s，帖子状态=%s" % (
                    r1.status_code, r2.status_code, r3.status_code, o_bad, before_orders, after_orders,
                    "不属于当前用户" in page_after, "只有已收录的帖子可以打回重开" in r_reopen_open.text, st), ok)
    except Exception as e:
        rep.add("S30", "越权", "想吃帖收录/重开/关联订单越权", "-", "403 且不可关联", "异常: %s" % e, False)

    # ================================================================
    # S31 收录三条件闭环 + 不满意保留 + 打回重开 + 同单不可复用
    # ================================================================
    try:
        ok = False
        if not admin_ok:
            rep.add("S31", "业务逻辑", "想吃帖收录三条件闭环与打回重开", "-", "关联订单+已完成+贴主满意→收录→可重开", "管理员账号不可用，跳过", False)
        else:
            close_dish = "收录闭环菜" + run
            A.get("/wishes/new")
            A.post_form("/wishes/new", {"dish_name": close_dish, "district": "云城区", "flavor": "标准"}, follow=True)
            pid = conn.execute("SELECT id FROM wish_posts WHERE dish_name = ? ORDER BY id DESC LIMIT 1", (close_dish,)).fetchone()["id"]
            A.post_json("/api/cart/clear", {})
            A.post_json("/api/cart/add", {"dish_id": dish_main["id"], "delta": 1})
            _, _, o_closed = place_order(A, addr_a, "想吃帖收录闭环", extra={"wish_post_id": str(pid)})
            page_early = A.post_form("/wishes/%d/satisfy" % pid, {"order_id": str(o_closed)}, follow=True)
            o_unlinked = o_review if o_review is not None else 1
            page_unlinked = A.post_form("/wishes/%d/satisfy" % pid, {"order_id": str(o_unlinked)}, follow=True)
            A.post_form("/orders/%d/pay" % o_closed, {}, follow=True)
            admin.post_form("/admin/orders/%d/accept" % o_closed, {}, follow=True)
            admin.post_form("/admin/orders/%d/deliver" % o_closed, {}, follow=True)
            page_paid = A.post_form("/wishes/%d/satisfy" % pid, {"order_id": str(o_closed)}, follow=True)
            A.post_form("/orders/%d/confirm" % o_closed, {}, follow=True)
            order_row = conn.execute("SELECT status, wish_post_id FROM orders WHERE id = ?", (o_closed,)).fetchone()
            page_dis = A.post_form("/wishes/%d/dissatisfied" % pid, {"order_id": str(o_closed)}, follow=True)
            st_after_dis = conn.execute("SELECT status FROM wish_posts WHERE id = ?", (pid,)).fetchone()["status"]
            page_ok = A.post_form("/wishes/%d/satisfy" % pid, {"order_id": str(o_closed)}, follow=True)
            post_row = conn.execute("SELECT * FROM wish_posts WHERE id = ?", (pid,)).fetchone()
            res = conn.execute("SELECT * FROM wish_resolutions WHERE post_id = ? ORDER BY id DESC LIMIT 1", (pid,)).fetchone()
            in_collected = A.get("/wishes/collected", params={"scope": "all", "q": close_dish})
            in_board = A.get("/wishes", params={"scope": "all", "q": close_dish})
            page_reopen = A.post_form("/wishes/%d/reopen" % pid, {}, follow=True)
            post_reopen = conn.execute("SELECT * FROM wish_posts WHERE id = ?", (pid,)).fetchone()
            res_reopen = conn.execute("SELECT * FROM wish_resolutions WHERE post_id = ? ORDER BY id DESC LIMIT 1", (pid,)).fetchone()
            page_reuse = A.post_form("/wishes/%d/satisfy" % pid, {"order_id": str(o_closed)}, follow=True)
            ok = (o_closed is not None and order_row is not None and order_row["status"] == "COMPLETED"
                  and order_row["wish_post_id"] == pid
                  and "尚未完成" in page_early.text and "未关联本想吃帖" in page_unlinked.text
                  and "关联订单尚未完成" in page_paid.text
                  and "仍不满意" in page_dis.text and st_after_dis == "OPEN"
                  and "已确认满意" in page_ok.text and post_row["status"] == "COLLECTED"
                  and post_row["collected_order_id"] == o_closed and res is not None and res["revoked_at"] is None
                  and ("/wishes/%d" % pid) in in_collected.text and "已收录" in in_collected.text
                  and ("/wishes/%d" % pid) not in in_board.text
                  and "已打回重开" in page_reopen.text and post_reopen["status"] == "OPEN"
                  and post_reopen["reopen_count"] == 1 and res_reopen["revoked_at"] is not None
                  and "已用于收录过本帖子" in page_reuse.text)
            rep.add("S31", "业务逻辑", "想吃帖收录三条件闭环与打回重开", "未完成订单尝试收录→关联其他订单尝试收录→仍不满意→满意收录→打回重开→同一订单再次收录",
                    "缺任一条件均被拒；仍不满意保留主榜；三条件满足后进入收录板块；重开后帖子回主榜且旧订单不可复用",
                    "订单关联帖子=%s，状态=%s，未完成提示=%s，未关联提示=%s，不满意后主榜状态=%s，收录状态=%s，收录板块可见=%s，主榜移除=%s，重开状态=%s/次数=%s，旧单复用提示=%s" % (
                        order_row["wish_post_id"] if order_row else None, order_row["status"] if order_row else None,
                        "尚未完成" in page_paid.text, "未关联本想吃帖" in page_unlinked.text, st_after_dis,
                        post_row["status"], ("/wishes/%d" % pid) in in_collected.text,
                        ("/wishes/%d" % pid) not in in_board.text,
                        post_reopen["status"], post_reopen["reopen_count"], "已用于收录过本帖子" in page_reuse.text), ok)
    except Exception as e:
        rep.add("S31", "业务逻辑", "想吃帖收录三条件闭环与打回重开", "-", "三条件收录闭环", "异常: %s" % e, False)

    # ================================================================
    # S32 商家上新回应：仅管理员、只能关联本店已上架菜品、同菜不可重复
    # ================================================================
    try:
        ok = False
        if not admin_ok:
            rep.add("S32", "业务逻辑", "商家上新回应权限与菜品关联校验", "-", "仅管理员且仅本店已上架菜品", "管理员账号不可用，跳过", False)
        else:
            admin_dish = conn.execute(
                "SELECT d.* FROM dishes d WHERE d.is_active = 1 AND d.store_id = (SELECT id FROM stores ORDER BY id LIMIT 1) "
                "ORDER BY d.id LIMIT 1").fetchone()
            other_dish = conn.execute(
                "SELECT d.* FROM dishes d WHERE d.is_active = 1 AND d.store_id != ? ORDER BY d.id LIMIT 1",
                (admin_dish["store_id"],)).fetchone()
            reply_dish = "商家回应菜" + run
            B.get("/wishes/new")
            B.post_form("/wishes/new", {"dish_name": reply_dish, "district": "云城区", "flavor": "等商家"}, follow=True)
            pid = conn.execute("SELECT id FROM wish_posts WHERE dish_name = ? ORDER BY id DESC LIMIT 1", (reply_dish,)).fetchone()["id"]
            r_user = B.post_form("/wishes/%d/merchant-new-dish" % pid, {
                "store_id": str(admin_dish["store_id"]), "dish_id": str(admin_dish["id"]),
                "content": "普通用户伪造商家回应"}, follow=False)
            admin.get("/wishes/%d" % pid)
            r_mismatch = admin.post_form("/wishes/%d/merchant-new-dish" % pid, {
                "store_id": str(admin_dish["store_id"]), "dish_id": str(other_dish["id"]),
                "content": "错店菜品回应测试"}, follow=True)
            admin.get("/admin/dishes")
            admin.post_form("/admin/dishes/%d/toggle" % admin_dish["id"], {}, follow=True)
            r_inactive = admin.post_form("/wishes/%d/merchant-new-dish" % pid, {
                "store_id": str(admin_dish["store_id"]), "dish_id": str(admin_dish["id"]),
                "content": "下架菜品回应测试"}, follow=True)
            admin.post_form("/admin/dishes/%d/toggle" % admin_dish["id"], {}, follow=True)
            admin.get("/wishes/%d" % pid)
            r_ok = admin.post_form("/wishes/%d/merchant-new-dish" % pid, {
                "store_id": str(admin_dish["store_id"]), "dish_id": str(admin_dish["id"]),
                "content": "已上新，欢迎下单品尝！"}, follow=True)
            r_dup = admin.post_form("/wishes/%d/merchant-new-dish" % pid, {
                "store_id": str(admin_dish["store_id"]), "dish_id": str(admin_dish["id"]),
                "content": "重复留言测试"}, follow=True)
            new_cnt = conn.execute("SELECT COUNT(*) AS c FROM wish_comments WHERE post_id = ? AND kind = 'NEW_DISH'", (pid,)).fetchone()["c"]
            st = conn.execute("SELECT status FROM wish_posts WHERE id = ?", (pid,)).fetchone()["status"]
            active_back = conn.execute("SELECT is_active FROM dishes WHERE id = ?", (admin_dish["id"],)).fetchone()["is_active"]
            ok = (r_user.status_code == 403 and "只能关联本店菜品" in r_mismatch.text
                  and "只能关联已上架的菜品" in r_inactive.text and "已留言告知" in r_ok.text
                  and "请勿重复发布" in r_dup.text and new_cnt == 1 and st == "REPLIED" and active_back == 1)
            rep.add("S32", "业务逻辑", "商家上新回应权限与菜品关联校验", "普通用户调用商家回应；管理员用他店菜品/已下架菜品回应；合法回应后重复提交同一菜品",
                    "普通用户 403；跨店与下架菜品被拒；合法回应成功且帖子变为商家已回应；重复同菜被唯一约束拒绝",
                    "普通用户=%d，跨店提示=%s，下架提示=%s，合法回应=%s，重复提示=%s，有效上新留言=%d，帖子状态=%s，菜品已恢复上架=%s" % (
                        r_user.status_code, "只能关联本店菜品" in r_mismatch.text, "只能关联已上架的菜品" in r_inactive.text,
                        "已留言告知" in r_ok.text, "请勿重复发布" in r_dup.text, new_cnt, st, active_back == 1), ok)
    except Exception as e:
        rep.add("S32", "业务逻辑", "商家上新回应权限与菜品关联校验", "-", "权限与关联校验生效", "异常: %s" % e, False)

    # ================================================================
    # S33 帖子 30 天到期自动关闭 + 留言校验与存储型 XSS
    # ================================================================
    try:
        exp_dish = "过期测试菜" + run
        C.get("/wishes/new")
        C.post_form("/wishes/new", {"dish_name": exp_dish, "district": "高新区", "flavor": "测试"}, follow=True)
        pid = conn.execute("SELECT id FROM wish_posts WHERE dish_name = ? ORDER BY id DESC LIMIT 1", (exp_dish,)).fetchone()["id"]
        C.get("/wishes/%d" % pid)
        r_empty = B.post_form("/wishes/%d/comment" % pid, {"content": ""}, follow=True)
        r_long = B.post_form("/wishes/%d/comment" % pid, {"content": "长" * 201}, follow=True)
        xss_comment = "<script>alert('wish')</script>"
        r_xss = B.post_form("/wishes/%d/comment" % pid, {"content": xss_comment}, follow=True)
        detail = A.get("/wishes/%d" % pid)
        c_cnt = conn.execute("SELECT COUNT(*) AS c FROM wish_comments WHERE post_id = ? AND kind = 'COMMENT'", (pid,)).fetchone()["c"]
        before_exp = conn.execute("SELECT status FROM wish_posts WHERE id = ?", (pid,)).fetchone()["status"]
        conn.execute("UPDATE wish_posts SET expires_at = '2000-01-01 00:00:00' WHERE id = ?", (pid,))
        conn.commit()
        after_exp_page = A.get("/wishes", params={"scope": "all", "q": exp_dish})
        st_after = conn.execute("SELECT status FROM wish_posts WHERE id = ?", (pid,)).fetchone()["status"]
        r_vote_closed = B.post_form("/wishes/%d/vote" % pid, {"value": "1"}, follow=True)
        ok = (r_empty.status_code == 200 and "1-200" in r_empty.text and "1-200" in r_long.text
              and xss_comment not in detail.text
              and "&lt;script&gt;alert(&#39;wish&#39;)&lt;/script&gt;" in detail.text and c_cnt == 1
              and before_exp == "OPEN" and st_after == "CLOSED"
              and ("/wishes/%d" % pid) not in after_exp_page.text and "不可投票" in r_vote_closed.text)
        rep.add("S33", "业务逻辑", "想吃帖 30 天到期自动关闭与留言校验", "空留言、201 字留言、<script> 留言；将 expires_at 改为过去后访问榜单并投票",
                "非法留言被拒；脚本被转义输出；超期帖子自动置为 CLOSED 并从主榜消失；已关闭帖子不可投票",
                "空留言提示=%s，超长提示=%s，XSS 原样=%s，转义后=%s，有效留言=%d，状态 %s→%s，主榜仍显示=%s，关闭后投票提示=%s" % (
                    "1-200" in r_empty.text, "1-200" in r_long.text, xss_comment in detail.text,
                    "&lt;script&gt;" in detail.text, c_cnt, before_exp, st_after,
                    ("/wishes/%d" % pid) in after_exp_page.text, "不可投票" in r_vote_closed.text), ok)
    except Exception as e:
        rep.add("S33", "业务逻辑", "想吃帖 30 天到期自动关闭与留言校验", "-", "超期自动关闭且留言安全", "异常: %s" % e, False)

    # ================================================================
    # S34 想吃榜与收录板块：地区筛选、搜索与注入防护
    # ================================================================
    try:
        local_dish = "本地区筛选菜" + run
        other_dish = "其他地区筛选菜" + run
        A.get("/wishes/new")
        A.post_form("/wishes/new", {"dish_name": local_dish, "district": "云城区", "flavor": "本地区"}, follow=True)
        C.get("/wishes/new")
        C.post_form("/wishes/new", {"dish_name": other_dish, "district": "东湖区", "flavor": "其他地区"}, follow=True)
        local_page = A.get("/wishes", params={"scope": "local"})
        other_page = A.get("/wishes", params={"scope": "other"})
        all_page = A.get("/wishes", params={"scope": "all"})
        dist_page = A.get("/wishes", params={"district": "东湖区"})
        search_page = A.get("/wishes", params={"scope": "all", "q": other_dish})
        inj_page = A.get("/wishes", params={"scope": "all", "q": "' OR 1=1 --"})
        xss_q = A.get("/wishes", params={"scope": "all", "q": "<script>alert(9)</script>"})
        col_local = A.get("/wishes/collected", params={"district": "云城区", "q": "双皮奶"})
        col_other = A.get("/wishes/collected", params={"district": "东湖区", "q": "双皮奶"})
        col_row = conn.execute("SELECT id FROM wish_posts WHERE status = 'COLLECTED' AND dish_name = '双皮奶' ORDER BY id LIMIT 1").fetchone()
        col_link = "/wishes/%d" % col_row["id"] if col_row is not None else "/wishes/0"
        ok = (local_dish in local_page.text and other_dish not in local_page.text
              and other_dish in other_page.text and local_dish not in other_page.text
              and local_dish in all_page.text and other_dish in all_page.text
              and other_dish in dist_page.text and local_dish not in dist_page.text
              and other_dish in search_page.text and local_dish not in search_page.text
              and inj_page.status_code == 200 and "没有找到匹配的想吃帖" in inj_page.text
              and "<script>alert(9)</script>" not in xss_q.text
              and "&lt;script&gt;alert(9)&lt;/script&gt;" in xss_q.text
              and col_link in col_local.text and col_link not in col_other.text)
        rep.add("S34", "业务逻辑", "想吃榜/收录板块地区筛选、搜索与注入防护", "A(云城区) 与 C(东湖区) 各发一帖；分别按本地区/其他地区/指定行政区/关键词访问；q=' OR 1=1 --；q=<script>alert(9)</script>",
                "本地区只显示本区、其他地区只显示外区、指定行政区精确筛选；搜索命中目标；注入无结果；XSS 被转义；收录板块按行政区筛选正确",
                "本地区命中=%s/%s，其他地区命中=%s/%s，全部=%s/%s，东湖区筛选=%s/%s，搜索=%s/%s，注入空结果=%s，XSS 转义=%s，收录筛选=%s/%s" % (
                    local_dish in local_page.text, other_dish in local_page.text,
                    other_dish in other_page.text, local_dish in other_page.text,
                    local_dish in all_page.text, other_dish in all_page.text,
                    other_dish in dist_page.text, local_dish in dist_page.text,
                    other_dish in search_page.text, local_dish in search_page.text,
                    "没有找到匹配的想吃帖" in inj_page.text,
                    "&lt;script&gt;alert(9)&lt;/script&gt;" in xss_q.text,
                    col_link in col_local.text, col_link in col_other.text), ok)
    except Exception as e:
        rep.add("S34", "业务逻辑", "想吃榜/收录板块地区筛选、搜索与注入防护", "-", "筛选与搜索正确", "异常: %s" % e, False)

    conn.close()

    # ---------------- 汇总输出 ----------------
    total = len(rep.rows)
    passed = sum(1 for r in rep.rows if r["passed"])
    print("\n== 汇总：%d / %d 通过 ==" % (passed, total))
    summary = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "base": base, "total": total, "passed": passed,
        "failed": total - passed, "results": rep.rows,
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print("报告已写入：%s" % os.path.abspath(args.out))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
