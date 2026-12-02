// 终端的配色和字体：网页终端（views/terminal.js）和录像播放器（replay.js）共用

import { effectiveTheme } from './prefs.js';

// 纸色终端配色：背景跟页面的 --sf 一致，随明暗主题切换
const TERMINAL_THEMES = {
  light: {
    background: '#faf9f5',
    foreground: '#141413',
    cursor: '#c4613f',
    cursorAccent: '#faf9f5',
    selectionBackground: 'rgba(217, 119, 87, 0.24)',
    scrollbarSliderBackground: 'rgba(20, 20, 19, 0.16)',
    scrollbarSliderHoverBackground: 'rgba(20, 20, 19, 0.32)',
    scrollbarSliderActiveBackground: 'rgba(165, 74, 41, 0.6)',
    black: '#141413',
    red: '#a63d32',
    green: '#5d6e44',
    yellow: '#8a5d12',
    blue: '#3b5f8a',
    magenta: '#86486f',
    cyan: '#2f6b6e',
    white: '#8c8b84',
    brightBlack: '#5e5d58',
    brightRed: '#c4513f',
    brightGreen: '#6f8350',
    brightYellow: '#a66f17',
    brightBlue: '#4a73a5',
    brightMagenta: '#a05a88',
    brightCyan: '#3a8286',
    brightWhite: '#b8b6ad',
  },
  dark: {
    background: '#262624',
    foreground: '#eceae2',
    cursor: '#e08a6b',
    cursorAccent: '#262624',
    selectionBackground: 'rgba(217, 119, 87, 0.32)',
    scrollbarSliderBackground: 'rgba(236, 234, 226, 0.16)',
    scrollbarSliderHoverBackground: 'rgba(236, 234, 226, 0.32)',
    scrollbarSliderActiveBackground: 'rgba(224, 138, 107, 0.6)',
    black: '#4d4c48',
    red: '#e5857a',
    green: '#a3b57f',
    yellow: '#d8a657',
    blue: '#8fb1d9',
    magenta: '#c99bc0',
    cyan: '#86bfbf',
    white: '#c9c7be',
    brightBlack: '#7a7973',
    brightRed: '#f0a095',
    brightGreen: '#bccb9b',
    brightYellow: '#e7bf7a',
    brightBlue: '#aac6e6',
    brightMagenta: '#dab5d4',
    brightCyan: '#a3d3d3',
    brightWhite: '#f5f3ec',
  },
};

/** 当前主题（或者指定的 light / dark）对应的终端配色 */
export function terminalTheme(theme = effectiveTheme()) {
  return TERMINAL_THEMES[theme] || TERMINAL_THEMES.light;
}

export const TERMINAL_FONT = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
