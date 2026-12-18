/* 食域智算 · 前端交互脚本（仅操作 DOM 文本，绝不拼接 HTML） */
(function () {
  'use strict';

  var csrfMeta = document.querySelector('meta[name="csrf-token"]');
  var csrfToken = csrfMeta ? csrfMeta.getAttribute('content') : '';
  var toastTimer = null;

  function getCsrf() {
    return csrfToken;
  }

  function toast(message, isError) {
    var el = document.getElementById('toast');
    if (!el) return;
    el.textContent = message;
    el.className = 'toast' + (isError ? ' error' : '');
    el.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.hidden = true; }, 2600);
  }

  function yuan(cents) {
    return '¥' + (Number(cents || 0) / 100).toFixed(2);
  }

  /* ---------- 购物车状态渲染 ---------- */
  function updateCartUI(state) {
    var bar = document.getElementById('cart-bar');
    if (!bar) return;
    var badge = document.getElementById('cart-badge');
    var totalEl = document.getElementById('cart-total');
    var hintEl = document.getElementById('cart-hint');
    var btn = document.getElementById('checkout-btn');

    if (state.count > 0) {
      badge.textContent = String(state.count);
      badge.hidden = false;
      totalEl.textContent = yuan(state.total_cents);
    } else {
      badge.hidden = true;
      totalEl.textContent = '未选购商品';
    }

    if (state.count === 0) {
      hintEl.textContent = '满 ' + yuan(state.min_order_cents) + ' 起送';
      btn.setAttribute('disabled', 'disabled');
    } else if (state.total_cents < state.min_order_cents) {
      hintEl.textContent = '差 ' + yuan(state.min_order_cents - state.total_cents) + ' 起送';
      btn.setAttribute('disabled', 'disabled');
    } else {
      hintEl.textContent = '另需配送费 ' + yuan(state.delivery_fee_cents);
      btn.removeAttribute('disabled');
    }

    var controls = document.querySelectorAll('[data-qty-ctrl]');
    Array.prototype.forEach.call(controls, function (ctrl) {
      var id = ctrl.getAttribute('data-qty-ctrl');
      var qty = (state.items && state.items[id]) ? Number(state.items[id]) : 0;
      ctrl.classList.toggle('has-qty', qty > 0);
      var num = ctrl.querySelector('[data-qty-num]');
      if (num) num.textContent = String(qty);
    });
  }

  function addToCart(dishId, delta) {
    return fetch('/api/cart/add', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': getCsrf()
      },
      body: JSON.stringify({ dish_id: dishId, delta: delta })
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) {
          var err = new Error(data.error || '操作失败，请稍后重试');
          err.handled = true;
          throw err;
        }
        return data;
      });
    });
  }

  document.addEventListener('click', function (e) {
    var addBtn = e.target.closest('[data-cart-add]');
    var minusBtn = e.target.closest('[data-cart-minus]');
    var btn = addBtn || minusBtn;
    if (!btn) return;
    var dishId = Number(addBtn ? btn.getAttribute('data-cart-add') : btn.getAttribute('data-cart-minus'));
    if (!Number.isInteger(dishId) || dishId <= 0) return;
    var delta = addBtn ? 1 : -1;
    btn.disabled = true;
    addToCart(dishId, delta).then(function (state) {
      updateCartUI(state);
    }).catch(function (err) {
      toast(err && err.message ? err.message : '操作失败，请稍后重试', true);
    }).then(function () {
      btn.disabled = false;
    });
  });

  /* ---------- 结算页：切换宿舍地址时联动展示动态配送费明细 ---------- */
  function setText(id, text) {
    var el = document.getElementById(id);
    if (el) el.textContent = text;
  }

  function updateCheckoutFee() {
    var form = document.getElementById('checkout-form');
    if (!form) return;
    var checked = form.querySelector('input[name="address_id"]:checked');
    if (!checked) return;
    var subtotal = Number(form.getAttribute('data-subtotal') || 0);
    function attr(name) { return Number(checked.getAttribute(name) || 0); }
    var fee = attr('data-fee');
    setText('fee-total', yuan(fee));
    setText('fee-base', yuan(attr('data-base')));
    setText('fee-distance', yuan(attr('data-distance-cents')));
    setText('fee-distance-label', '（' + attr('data-distance-m') + ' 米）');
    setText('fee-weather', yuan(attr('data-weather-cents')));
    setText('fee-weather-label', '（' + (checked.getAttribute('data-weather-label') || '') + '）');
    setText('fee-capacity', yuan(attr('data-capacity-cents')));
    setText('fee-capacity-label', '（' + (checked.getAttribute('data-capacity-label') || '') + '）');
    setText('sum-total', yuan(subtotal + fee));
  }

  document.addEventListener('change', function (e) {
    if (e.target && e.target.name === 'address_id') updateCheckoutFee();
  });

  /* ---------- 登录 / 注册面板切换 ---------- */
  document.addEventListener('click', function (e) {
    var tab = e.target.closest('[data-auth-tab]');
    if (!tab) return;
    var name = tab.getAttribute('data-auth-tab');
    var panels = document.querySelectorAll('[data-auth-panel]');
    Array.prototype.forEach.call(panels, function (p) {
      p.hidden = p.getAttribute('data-auth-panel') !== name;
    });
    var tabs = document.querySelectorAll('.auth-tab[data-auth-tab]');
    Array.prototype.forEach.call(tabs, function (t) {
      t.classList.toggle('active', t.getAttribute('data-auth-tab') === name);
    });
    var alert = document.querySelector('.form-alert');
    if (alert) alert.hidden = true;
  });

  /* ---------- 表单：二次确认与防重复提交 ---------- */
  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    var msg = form.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) {
      e.preventDefault();
      return;
    }
    if (form.hasAttribute('data-once')) {
      var submitBtn = form.querySelector('button[type="submit"]');
      if (submitBtn) {
        window.setTimeout(function () { submitBtn.disabled = true; }, 0);
      }
    }
  }, true);

  /* ---------- 返回上一页 ---------- */
  document.addEventListener('click', function (e) {
    var back = e.target.closest('[data-history-back]');
    if (back) window.history.back();
  });

  /* ---------- 想吃榜 · 商家上新：按所选商家过滤本店已上架菜品 ---------- */
  function syncDishOptions(form) {
    var storeSel = form.querySelector('[data-store-select]');
    var dishSel = form.querySelector('[data-dish-select]');
    if (!storeSel || !dishSel) return;
    var storeId = storeSel.value;
    Array.prototype.forEach.call(dishSel.options, function (opt) {
      if (!opt.value) return;
      var match = !!storeId && opt.getAttribute('data-store') === storeId;
      opt.hidden = !match;
      opt.disabled = !match;
      if (!match && opt.selected) dishSel.value = '';
    });
    if (!storeId) dishSel.value = '';
  }

  function initStoreForms() {
    Array.prototype.forEach.call(document.querySelectorAll('[data-store-form]'), function (form) {
      syncDishOptions(form);
      var storeSel = form.querySelector('[data-store-select]');
      if (storeSel) {
        storeSel.addEventListener('change', function () { syncDishOptions(form); });
      }
    });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initStoreForms);
  } else {
    initStoreForms();
  }
})();
