// cpu-features 是原生模块，Workers 上不可用；ssh2 在 try/catch 里调用它，抛错即可。
module.exports = () => {
  throw new Error('cpu-features 在 Workers 上不可用');
};
