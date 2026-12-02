// 在样式表加载前套上主题和侧栏状态，避免刷新时先闪一下默认样式。
// 普通脚本（不是模块），在 <head> 里同步执行。只读偏好键，不碰任何凭据。
(function () {
  try {
    var t = localStorage.getItem('cfssh.theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
    if (localStorage.getItem('cfssh.sidebar') === 'collapsed') document.documentElement.setAttribute('data-sidebar', 'collapsed');
    var l = localStorage.getItem('cfssh.lang');
    if (l !== 'zh' && l !== 'en') l = String((navigator.languages && navigator.languages[0]) || navigator.language || '').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en';
    document.documentElement.setAttribute('lang', l === 'en' ? 'en' : 'zh-CN');
  } catch (e) {
    // 隐私模式等情况下读不到，按默认显示
  }
})();
