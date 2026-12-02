// Workers 禁止运行时编译 WebAssembly，ssh2 的 poly1305 wasm 无法加载。
// Workers 的 node:crypto 也没有 'chacha20'，ssh2 会自动从算法列表里剔除
// chacha20-poly1305@openssh.com，所以这里只需让初始化成功即可。
module.exports = async () => ({
  _malloc: () => 0,
  cwrap: () => () => {
    throw new Error('chacha20-poly1305 在 Workers 上不可用');
  },
});
