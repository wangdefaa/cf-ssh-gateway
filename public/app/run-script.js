// 任务回放的纯逻辑：各步什么时候出现在终端里，怎么拼成录像播放器认的格式（asciicast v3 风格的 NDJSON）。
// 不碰页面，单元测试直接引用（test/unit-run-replay.mjs）。拼什么文字在 run-replay.js

/**
 * 每一步的命令、结果出现的时刻（毫秒，从任务开始算）：命令在这一步开始时出现，输出和结果在做完时出现。
 * 时间只往前走：步骤有重叠（客户端并发调用）时，后一步等前一步的结果出来再出现
 */
export function runSchedule(runTs, steps) {
  let cursor = 0;
  return steps.map((c) => {
    const raw = Number(c.ts) - Number(runTs);
    const start = Number.isFinite(raw) && raw > 0 ? raw : 0;
    const dur = Number(c.duration_ms);
    const cmdAt = Math.max(cursor, start);
    const outAt = Math.max(cmdAt, start + (Number.isFinite(dur) && dur > 0 ? dur : 0));
    cursor = outAt;
    return { cmdAt, outAt };
  });
}

/**
 * 自己拼进去的文字（命令、路径、说明）：换行写成回车换行，其余控制字符一律去掉，
 * 审计里的命令是客户端给的，不能让它带转义序列改画面
 */
export function termLine(s) {
  return String(s ?? '')
    .replace(/\r\n?/g, '\n')
    .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, '')
    .replace(/\n/g, '\r\n');
}

/** 命令的输出：颜色这些转义序列照原样（播放器会过滤危险的），只把单独的换行补成回车换行 */
export function termOutput(s) {
  return String(s ?? '').replace(/(?<!\r)\n/g, '\r\n');
}

/**
 * 一块录像文字。events 是按时刻排好的 [时刻（毫秒）, 文字]，prev 是上一块最后一个事件的时刻，header 只有第 0 块有。
 * 播放器的事件是 [距上一个事件的秒数, 'o', 文字]；文字是空的也写上，时间照样往前走，块与块之间才接得上
 */
export function castChunk(events, prev = 0, header = null) {
  const lines = header ? [JSON.stringify(header)] : [];
  let last = prev;
  for (const [at, text] of events) {
    const now = Math.max(last, Number(at) || 0);
    lines.push(JSON.stringify([(now - last) / 1000, 'o', String(text ?? '')]));
    last = now;
  }
  return lines.join('\n');
}
