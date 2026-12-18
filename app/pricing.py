# -*- coding: utf-8 -*-
"""动态配送费计算引擎（db.py 与 app.py 共用，不依赖 Flask）。

配送费 = 起步配送费（商家 200 米内）
       + 距离附加（超出 200 米后每 100 米加收 1.20 元，不足 100 米按 100 米计）
       + 天气附加（按当日天气状态：晴/多云 0 元，小雨 0.80 元，大雨 2.00 元，雨雪 2.50 元）
       + 运力附加（按 待配送订单数 / 在岗骑手数 的负载比：≤1 不加价，≤2 加 1 元，≤3 加 2 元，更高加 3 元）

说明：所有金额均为整数“分”。运力附加是单调的阶梯函数，负载越高、在岗骑手越少，附加越高；
在岗骑手为 0 时返回不可配送，而不是给出一个“天价”——避免出现无人可送却仍能下单的情况。
"""
import math

DISTANCE_FREE_M = 200
DISTANCE_STEP_M = 100
DISTANCE_STEP_CENTS = 120

# 天气状态 -> (中文标签, 附加费（分）)
WEATHER_PRESETS = {
    "sunny": ("晴", 0),
    "cloudy": ("多云", 0),
    "rain": ("小雨", 80),
    "heavy_rain": ("大雨", 200),
    "snow": ("雨雪", 250),
}
WEATHER_ORDER = ["sunny", "cloudy", "rain", "heavy_rain", "snow"]
DEFAULT_WEATHER = {"state": "sunny", "label": "晴", "surcharge_cents": 0}

# 负载比上限 -> (附加费（分）, 运力标签)
CAPACITY_LEVELS = [
    (1.0, 0, "运力充足"),
    (2.0, 100, "运力偏紧"),
    (3.0, 200, "运力紧张"),
]
CAPACITY_MAX_CENTS = 300
CAPACITY_MAX_LABEL = "运力严重不足"


def yuan(cents):
    return "%.2f" % (int(cents) / 100.0)


def distance_m(store, building):
    """商家与宿舍楼在校园平面上的直线距离（米），取整。"""
    dx = int(store["pos_x"]) - int(building["pos_x"])
    dy = int(store["pos_y"]) - int(building["pos_y"])
    return int(round(math.hypot(dx, dy)))


def distance_fee_cents(dist_m):
    if dist_m <= DISTANCE_FREE_M:
        return 0
    steps = int(math.ceil((dist_m - DISTANCE_FREE_M) / float(DISTANCE_STEP_M)))
    return steps * DISTANCE_STEP_CENTS


def capacity_fee_cents(on_duty, load):
    """返回 (附加费（分）或 None 表示不可配送, 运力标签, 负载比)。"""
    if on_duty <= 0:
        return None, "无在岗骑手", None
    ratio = load / float(on_duty)
    for limit, fee, label in CAPACITY_LEVELS:
        if ratio <= limit + 1e-9:
            return fee, label, ratio
    return CAPACITY_MAX_CENTS, CAPACITY_MAX_LABEL, ratio


def quote(store, building, weather=None, on_duty=0, load=0):
    """计算一笔配送报价；返回的 dict 可直接作为模板上下文。"""
    weather = weather or DEFAULT_WEATHER
    dist = distance_m(store, building)
    base = int(store["delivery_fee_cents"])
    dist_fee = distance_fee_cents(dist)
    weather_fee = int(weather["surcharge_cents"])
    cap_fee, cap_label, ratio = capacity_fee_cents(on_duty, load)
    available = cap_fee is not None
    total = base + dist_fee + weather_fee + (cap_fee or 0)
    detail = ("起步价 ¥%s + 距离费 ¥%s（%d 米）+ 天气附加 ¥%s（%s）+ 运力附加 ¥%s（%s）" % (
        yuan(base), yuan(dist_fee), dist, yuan(weather_fee), weather["label"],
        yuan(cap_fee or 0), cap_label))
    return {
        "available": available,
        "distance_m": dist,
        "base_cents": base,
        "distance_cents": dist_fee,
        "weather_cents": weather_fee,
        "weather_label": weather["label"],
        "capacity_cents": cap_fee or 0,
        "capacity_label": cap_label,
        "on_duty": on_duty,
        "load": load,
        "load_ratio": ratio,
        "total_cents": total,
        "detail": detail,
    }
