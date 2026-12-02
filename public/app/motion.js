// 动效的底层小工具：读样式表里的时长、等动画结束、视图过渡、高度过渡。
// 不依赖别的模块，dom.js、i18n.js、prefs.js 都可以引用。时长和曲线都写在 app.css 的 :root 里，这里不写死。

const root = document.documentElement;
const reduceQuery = window.matchMedia('(prefers-reduced-motion: reduce)');

/** 系统设置了「减少动态效果」 */
export function reducedMotion() {
  return reduceQuery.matches;
}

/** 读 :root 上的时长变量（--t2、--busy-delay 等），返回毫秒。样式表还没生效时用 fallback */
export function cssMs(name, fallback = 0) {
  const raw = getComputedStyle(root).getPropertyValue(name).trim();
  const m = raw.match(/^(-?[\d.]+)(ms|s)$/);
  if (!m) return fallback;
  const n = Number(m[1]) * (m[2] === 's' ? 1000 : 1);
  return Number.isFinite(n) ? n : fallback;
}

// 动画本该结束却没等到（页面在后台、动画被暂停）时，多等这么久就不等了
const SAFETY_MS = 1000;

/**
 * 等元素上正在播的动画和过渡都结束（先改样式、加类名，再调用）。用来代替「写死一个毫秒数再移除元素」。
 * 循环动画（闪烁块）不等；没有动画时立刻结束。subtree 为 false 时只看元素自己。
 */
export function afterAnimations(el, { subtree = true } = {}) {
  if (!el || typeof el.getAnimations !== 'function') return Promise.resolve();
  let longest = 0;
  const list = el.getAnimations({ subtree }).filter((a) => {
    const timing = a.effect && typeof a.effect.getComputedTiming === 'function' ? a.effect.getComputedTiming() : null;
    const end = timing ? Number(timing.endTime) : 0;
    if (!Number.isFinite(end)) return false;
    longest = Math.max(longest, end - (Number(a.currentTime) || 0));
    return true;
  });
  if (!list.length) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, longest + SAFETY_MS);
    Promise.allSettled(list.map((a) => a.finished)).then(() => {
      clearTimeout(timer);
      resolve();
    });
  });
}

let vtSeq = 0;

/**
 * 整页级的切换（语言、主题、登录进入和退出）走视图过渡：update 里把画面换好，浏览器在新旧两张画面之间过渡。
 * kind 写到 <html data-vt>，样式按它区分（不用 types 参数，老一点的 Firefox 不认）。
 * 浏览器不支持、页面不可见时直接执行 update。减少动效时默认也直接执行；传 reduced: 'fade' 表示照样过渡，
 * 样式里减少动效那一段只留淡入淡出。
 * update 可以返回 Promise，但它没结束前页面停在旧画面上、不响应操作，别等太久。
 * 返回的 Promise 在 update 执行完后结束。
 */
export function withViewTransition(update, kind, { reduced = 'skip' } = {}) {
  const direct =
    typeof document.startViewTransition !== 'function' || document.hidden || (reducedMotion() && reduced !== 'fade');
  if (direct) {
    try {
      return Promise.resolve(update());
    } catch (err) {
      return Promise.reject(err);
    }
  }
  const my = ++vtSeq;
  root.dataset.vt = kind;
  const vt = document.startViewTransition(() => update());
  // 上一次过渡还没完又来一次时，前一次会被跳过；只有最后一次结束才去掉标记
  const clear = () => {
    if (vtSeq === my) delete root.dataset.vt;
  };
  vt.finished.then(clear, clear);
  // 过渡被跳过时 ready 会拒绝，画面其实已经换好了
  vt.ready.catch(() => {});
  return vt.updateCallbackDone;
}

const heightSeq = new WeakMap();

/**
 * 容器里的内容要变（换一批子节点、展开一行）时，高度从旧的过渡到新的，不是一下跳过去。
 * mutate() 里改 DOM。容器不可见、或者高度没变时只执行 mutate。返回过渡结束的 Promise。
 */
export function animateHeight(el, mutate) {
  const from = el.isConnected ? el.offsetHeight : 0;
  mutate();
  if (!from) return Promise.resolve();
  // 上一次过渡还没完时身上带着写死的高度，先去掉才量得到新内容的高度
  el.style.height = '';
  const to = el.offsetHeight;
  if (from === to) {
    el.classList.remove('is-swapping');
    return Promise.resolve();
  }
  const my = (heightSeq.get(el) || 0) + 1;
  heightSeq.set(el, my);
  el.classList.add('is-swapping');
  el.style.height = `${from}px`;
  void el.offsetHeight;
  el.style.height = `${to}px`;
  return afterAnimations(el, { subtree: false }).then(() => {
    if (heightSeq.get(el) !== my) return;
    el.classList.remove('is-swapping');
    el.style.height = '';
  });
}
