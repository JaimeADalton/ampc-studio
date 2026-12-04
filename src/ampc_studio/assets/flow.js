"use strict";
/* Two views of the real data of the current job, both fed by the engine trace (trace.py).
   Film: one block, operation by operation, at a pace a person can follow.
   Live: the algebra of the blocks at the pace the engine really processed them.
   Every frame is a pure function of time. A byte keeps its colour wherever it goes. */
(() => {
  const $ = (id) => document.getElementById(id);
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const panel = $("algorithm-flow"), canvas = $("film-canvas"), g = canvas.getContext("2d");
  const SPEEDS = [1, 2, 4, 0.5], PACES = [1, 1000, 10000, 100000];
  const INK = "#dbe8ef", DIM = "#8fa9b8", ACCENT = "#58d7c2", EMPTY = "#1d3747";
  const phases = {
    upload: "Cargando el archivo en este equipo",
    header: "Preparando la cabecera",
    derive: "Derivando claves separadas con HMAC-SHA-512",
    prepare: "Preparando el registro",
    transform: "Aplicando AMPC v5",
    mix: "Mezclando el archivo completo con Feistel",
    unmix: "Invirtiendo la mezcla Feistel del archivo",
    seal: "Calculando los dos sellos HMAC-SHA-512",
    authenticate: "Verificando la etiqueta externa del archivo completo",
    authenticate_content: "Verificando la etiqueta que vincula el contenido recuperado",
    inverse: "Invirtiendo AMPC v5",
    manifest: "Procesando el manifiesto final",
    publish: "Publicando el resultado completo",
  };

  let job = null, request = null, data = null, scenes = [], steps = [];
  let index = 0, time = 0, speed = 0, playing = false, stopAt = Infinity;
  let live = false, clock = 0, pace = 0, fetched = 0;
  let loading = false, ticket = 0, last = 0, looping = false;
  // `held` is the slider under the pointer. `film` keeps the place in the film during the live view.
  let held = null, film = null;
  let W = 1200, H = 700, narrow = false;

  // Values and easing
  const clamp = (value) => Math.min(1, Math.max(0, value));
  const part = (t, from, to) => { const u = clamp((t - from) / (to - from)); return u * u * (3 - 2 * u); };
  const mix = (a, b, t) => a + (b - a) * t;
  const between = (a, b, t) => [mix(a[0], b[0], t), mix(a[1], b[1], t)];
  const hex = (value) => value.toString(16).padStart(2, "0").toUpperCase();
  const line = (values) => Array.from(values, hex).join("");
  const bytes = (text) => Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
  const big = (values) => BigInt(`0x${line(values)}`);
  const toBytes = (value) => bytes(BigInt.asUintN(256, value).toString(16).padStart(64, "0"));
  const printable = (value) => value > 32 && value < 127;
  const digits = (value, set) => String(value).replace(/\d/g, (digit) => set[digit]);
  const power = (value) => digits(value, "⁰¹²³⁴⁵⁶⁷⁸⁹");
  const sub = (value) => digits(value, "₀₁₂₃₄₅₆₇₈₉");
  const named = (value) => `${hex(value)}${printable(value) ? ` «${String.fromCharCode(value)}»` : ""}`;

  /* The twelve steps of one substitution S, or of its inverse. Each is [left, right, f]. */
  function substitute(value, keys, inverse) {
    const list = [...keys].map((key) => parseInt(key, 16));
    if (inverse) list.reverse();
    let left = value >> 4, right = value & 15;
    const result = [[left, right]];
    for (const key of list) {
      const x = inverse ? left : right;
      const f = ((x * 7) ^ key ^ ((x << 1) & 15) ^ (x >> 1)) & 15;
      [left, right] = inverse ? [right ^ f, left] : [right, left ^ f];
      result.push([left, right, f]);
    }
    return result;
  }
  const outcome = (chain) => chain.at(-1)[0] * 16 + chain.at(-1)[1];

  /* One byte of one pass of a round: output = S(input + neighbour + mask + position + round). */
  function operation(round, pass, done) {
    const i = pass ? 31 - done : done, info = round.passes[pass], output = round.states[pass + 1];
    return {
      i, done, round: round.round, input: round.states[pass][i], output: output[i],
      neighbour: output[pass ? i + 1 : i - 1] ?? info.edge, mask: info.masks[i], mixed: info.mixed[i], keys: info.keys[i],
    };
  }

  // Drawing
  const KEYS = { I: "#58d7c2", W: "#f4cb6e", H: "#74a9ff", M: "#ff93b5", V: "#bb9dff" }, GOOD = "#8ee6a0";
  const stops = [[52, 84, 158], [38, 148, 160], [126, 198, 140], [244, 203, 110]];
  const colours = Array.from({ length: 256 }, (_, value) => {
    const at = value / 85, i = Math.min(2, Math.floor(at));
    return `rgb(${stops[i].map((channel, k) => Math.round(mix(channel, stops[i + 1][k], at - i)))})`;
  });
  function write(text, x, y, size, colour = INK, align = "center", mono = false) {
    g.font = `600 ${size}px ${mono ? "ui-monospace, Consolas, monospace" : "Arial, sans-serif"}`;
    g.fillStyle = colour;
    g.textAlign = align;
    g.fillText(text, x, y);
  }
  function stroke(points, colour, width = 2, alpha = 1) {
    g.globalAlpha = alpha;
    g.strokeStyle = colour;
    g.lineWidth = width;
    g.beginPath();
    points.forEach(([x, y]) => g.lineTo(x, y));
    g.stroke();
    g.globalAlpha = 1;
  }
  function tile([x, y], size, value, { alpha = 1, label, ghost = false, ring = false } = {}) {
    if (alpha <= 0.01 || size < 1) return;
    const empty = value === null, small = size < 15;
    g.globalAlpha = alpha;
    g.fillStyle = empty || ghost ? EMPTY : colours[value];
    g.beginPath();
    if (small) g.rect(x - size / 2, y - size / 2, size, size);
    else g.roundRect(x - size / 2, y - size / 2, size, size, size * 0.16);
    g.fill();
    if (ghost || ring) {
      g.strokeStyle = ring === true ? "#fff" : ring || DIM;
      g.lineWidth = ring ? 3 : 1;
      g.stroke();
    }
    const text = label ?? (empty ? "" : hex(value));
    const dark = !empty && !ghost && value > 72;
    if (text !== "" && !small) write(text, x, y + 1, size * (text.length > 2 ? 0.38 : 0.44), dark ? "#0b1c28" : "#fff", "center", true);
    g.globalAlpha = 1;
  }
  // The sums of the alphabets go up to 510, so they carry their own number.
  const number = (at, size, digit, options) => tile(at, size, digit >> 1, { label: String(digit), ...options });
  function place(i, perRow, pitch, x, y) {
    return [x + ((i % perRow) - (perRow - 1) / 2) * pitch, y + Math.floor(i / perRow) * pitch];
  }
  const grid = (columns, pitch, x, y, count = 32) => (i) => place(i, columns, pitch, x, y - ((Math.ceil(count / columns) - 1) / 2) * pitch);
  const home28 = (i) => place(i, narrow ? 14 : 28, 40, W / 2, 30);
  const home32 = (i) => place(i, narrow ? 16 : 32, 36, W / 2, 30);
  function row(values, where, size, options) {
    values.forEach((value, i) => tile(where(i), size, value, options?.(i)));
  }
  /* A tile on its way. `trail` leaves a line from the place it comes from. */
  function fly(from, to, t, size, value, { bend = 0.1, trail, ...options } = {}) {
    const at = (v) => {
      const [x, y] = between(from, to, v), lift = Math.sin(v * Math.PI) * bend;
      return [x + (to[1] - from[1]) * lift, y - (to[0] - from[0]) * lift];
    };
    if (trail && t > 0 && t < 1) stroke(Array.from({ length: 13 }, (_, n) => at((t * n) / 12)), trail, 2, 0.7);
    const [first, last = first] = [size].flat();
    tile(at(t), mix(first, last, t), value, options);
  }
  function keyIcon(x, y, colour, scale = 1) {
    stroke([[x - 2 * scale, y], [x + 18 * scale, y], [x + 18 * scale, y + 7 * scale]], colour, 4 * scale);
    stroke([[x + 11 * scale, y], [x + 11 * scale, y + 6 * scale]], colour, 4 * scale);
    g.beginPath();
    g.arc(x - 9 * scale, y, 7 * scale, 0, 7);
    g.stroke();
  }
  /* Every HMAC looks the same: all the inputs go in, and only then does the result come out. */
  function machine([x, y], colour, heat, radius = 40) {
    g.beginPath();
    g.arc(x, y, radius, 0, 7);
    g.fillStyle = "#12303f";
    g.fill();
    g.strokeStyle = colour;
    g.lineWidth = 2 + 4 * heat;
    g.stroke();
    for (let n = 0; n < 12; n++) {
      const turn = n * 0.5236 + heat * 2;
      stroke([radius, radius + 5 + 6 * heat].map((r) => [x + Math.cos(turn) * r, y + Math.sin(turn) * r]), colour, 3);
    }
    write("HMAC", x, y - radius * 0.22, radius * 0.4);
    keyIcon(x - radius * 0.1, y + radius * 0.35, colour, radius / 50);
  }
  function hash(u, inputs, centre, colour, outputs, radius) {
    for (const [values, at, size] of inputs) {
      values.forEach((value, i) => {
        const t = part(u, 0.04 + (0.2 * i) / values.length, 0.24 + (0.2 * i) / values.length);
        if (t > 0 && t < 1) fly(at(i), centre, t, [size, 5], value);
      });
    }
    machine(centre, colour, part(u, 0.1, 0.35) - part(u, 0.5, 0.75), radius);
    for (const [values, at, size] of outputs) {
      values.forEach((value, i) => {
        const t = part(u, 0.52 + (0.2 * i) / values.length, 0.76 + (0.2 * i) / values.length);
        if (t > 0) fly(centre, at(i), t, [5, size], value);
      });
    }
  }
  const pending = (text) => write(text, W / 2, H / 2, narrow ? 20 : 26, DIM);
  const changes = (b, r) => (i) => (b.encoded_offset + i < b.size / 2) === (r % 2 === 0);
  const back = (draw) => (u, b) => draw(1 - u, b);
  const span = (draw, from, to) => (u, b) => draw(mix(from, to, u), b);

  /* The road so far: the block after each stage, always in the same place. */
  function drawTrail(b, stage) {
    const list = [["archivo", b.plain], ["sumas v", b.positions.map((item) => item.digit >> 1)], ["número D", b.determinant], ["matriz, d", b.matrix[3]], ["12 rondas", b.stored], ["Feistel", b.mix.length > 7 ? b.mix[7] : []]];
    if (b.inverse) list.reverse();
    const pitch = narrow ? 6 : 8, step = narrow ? 98 : 190;
    list.forEach(([name, values], n) => {
      const x = W / 2 + (n - 2.5) * step, y = H - 46, at = grid(8, pitch, x, y);
      for (let i = 0; i < 32; i++) tile(at(i), pitch - 1, n < stage ? values[i] ?? null : null);
      write(name, x, H - 14, narrow ? 12 : 14, n === stage ? ACCENT : DIM);
      if (n === stage) {
        g.strokeStyle = ACCENT;
        g.lineWidth = 2;
        g.strokeRect(x - pitch * 4 - 4, y - pitch * 2 - 4, pitch * 8 + 7, pitch * 4 + 7);
      }
      if (n) write("→", x - step / 2, y, 18, n <= stage ? ACCENT : "#35566a");
    });
  }

  // Keys
  function fileIcon(x, y, lit, colour) {
    [26, 10, 46, 46, 14, 14].forEach((width, n) => {
      g.fillStyle = lit.includes(n) ? colour : "#27465a";
      g.fillRect(x, y - 13, width, 26);
      x += width + 4;
    });
  }
  const USES = [["I", "cifra los bloques", [2, 3]], ["W", "mezcla las dos mitades", [2, 3]], ["H", "sella la cabecera", [1]], ["M", "sella el contenido", [4]], ["V", "sella todo el archivo", [5]]];
  const drawStart = (count) => (u, b) => {
    const centre = narrow ? [300, 400] : [400, 390], keyAt = narrow ? [90, 400] : [150, 390], columns = narrow ? 16 : 32;
    const header = [...b.salt, ...b.nonce, ...b.diversifier], at = grid(columns, 35, W / 2, narrow ? 130 : 105, 64);
    const names = narrow ? [["sal", W / 2, 52], ["", 0, 0], ["", 0, 0]] : [["sal", 320, 60], ["nonce", 880, 60], ["diversificador", W / 2, 152]];
    names.forEach(([name, x, y]) => write(name, x, y, 17, DIM));
    header.forEach((value, i) => tile(at(i), 32, value, { alpha: count < 0 ? part(u, i * 0.008, 0.2 + i * 0.008) : 1 }));
    if (count < 0) return;
    const enter = count ? 1 : part(u, 0.3, 0.6);
    write("tu clave de recuperación", keyAt[0], keyAt[1] + 52, narrow ? 14 : 17, DIM);
    keyIcon(...keyAt, "#fff", 2.2);
    if (enter > 0 && enter < 1) keyIcon(...between(keyAt, centre, enter), "#fff", 2.2 - enter);
    hash(count ? 1 : u, count ? [] : [[header, at, 32]], centre, count ? KEYS[USES[count - 1][0]] : "#fff", [], 58);
    USES.slice(0, count).forEach(([name, use, lit], n) => {
      const t = n === count - 1 ? part(u, 0.05, 0.5) : 1, [x, y] = between(centre, narrow ? [60, 560 + n * 72] : [620, 225 + n * 82], t);
      keyIcon(x, y, KEYS[name], 1.5);
      write(name, x + 50, y, 24, KEYS[name]);
      if (t === 1) fileIcon(x + 90, y, lit, KEYS[name]);
      if (t === 1) write(use, x + 285, y, narrow ? 17 : 22, INK, "left");
    });
  };
  const opening = [{ name: "Claves", steps: [
    [6, "Cada archivo empieza con 64 bytes aleatorios. Se guardan a la vista en su cabecera.", drawStart(-1)],
    [8, "Los bytes de la cabecera y tu clave de recuperación entran juntos en HMAC, que los mezcla sin vuelta atrás.", drawStart(0)],
    ...["De ahí sale la clave I, que cifrará los bloques uno a uno.", "La clave W mezclará las dos mitades del archivo.", "La clave H sella la cabecera.", "La clave M sella el contenido.", "La clave V sella el archivo entero."].map((text, n) => [4, text, drawStart(n + 1)]),
  ] }];

  // Reading
  const fileByte = (b, position) => position >= 16 && position < 16 + b.length;
  function drawFile(t, b) {
    const perRow = narrow ? 14 : 28, pitch = narrow ? 40 : 40, active = (b.block - b.context_block) * 28;
    b.context.forEach((value, i) => {
      const own = i - active, mine = own >= 0 && own < 28;
      const from = place(i, perRow, pitch, W / 2, narrow ? 190 : 170);
      const lift = mine ? part(t, 0.55 + own * 0.007, 0.78 + own * 0.007) : 0;
      const shown = part(t, (i / b.context.length) * 0.2, (i / b.context.length) * 0.2 + 0.08);
      fly(from, mine ? home28(own) : from, lift, 36, value, {
        alpha: shown * (mine ? 1 : 1 - part(t, 0.5, 0.75) * 0.8), bend: 0.05,
        ghost: !fileByte(b, b.context_block * 28 + i),
        ring: mine && t > 0.35 && lift < 0.02,
        label: t < 0.35 && printable(value) ? String.fromCharCode(value) : undefined,
      });
    });
  }

  // Seeds
  const drawSeeds = (n) => (u, b) => {
    const [pitch, radius] = narrow ? [17, 32] : [21, 34];
    const at = (x, y) => grid(8, pitch, x, y);
    const spots = narrow
      ? { out: [130, 190], link: [470, 190], chain: [300, 390], domain: [300, 590], seeds: [[100, 810], [300, 810], [500, 810]], m: [[300, 270], [300, 490], [100, 705], [300, 705], [500, 705]] }
      : { out: [120, 225], link: [120, 460], chain: [425, 340], domain: [725, 340], seeds: [[1080, 150], [1080, 340], [1080, 530]], m: [[270, 340], [575, 340], [900, 150], [900, 340], [900, 530]] };
    const first = !b.previous.length, size = pitch - 2;
    const nodes = [
      [first ? "diversificador" : "salida del bloque anterior", first ? bytes(job.trace.diversifier) : b.previous, spots.out],
      [first ? "nonce" : "cadena anterior", first ? bytes(job.trace.nonce) : b.link, spots.link],
      ["cadena", b.seeds[0], spots.chain], ["dominio del bloque", b.seeds[1], spots.domain],
      ["alfabetos", b.seeds[4], spots.seeds[0]], ["matriz", b.seeds[2], spots.seeds[1]], ["12 rondas", b.seeds[3], spots.seeds[2]],
    ];
    // [inputs, output, machine] of each HMAC, as places in `nodes`.
    const links = [[[0, 1], 2], [[2], 3], [[3], 4], [[3, 2], 5], [[3], 6]];
    if (b.inverse) row(b.stored, home32, 33, () => ({ alpha: 0.45 }));
    else row(b.plain, home28, 35, () => ({ alpha: 0.45 }));
    links.slice(0, n + 1).forEach(([inputs, output], k) => {
      for (const input of inputs) stroke([nodes[input][2], spots.m[k]], "#35566a", 2);
      stroke([spots.m[k], nodes[output][2]], k < n || u > 0.5 ? KEYS.I : "#35566a", 2);
    });
    nodes.forEach(([name, values, [x, y]], k) => {
      if (k > n + 2 || (k === n + 2 && u < 0.5)) return;
      write(name, x, y - 2 * pitch - 13, narrow ? 15 : 17, k === n + 2 ? ACCENT : DIM);
      if (k < n + 2) row(values, at(x, y), size);
    });
    links.slice(0, n + 1).forEach(([inputs, output], k) => {
      const active = k === n;
      hash(active ? u : 1, active ? inputs.map((input) => [nodes[input][1], at(...nodes[input][2]), size]) : [], spots.m[k], KEYS.I,
        active ? [[nodes[output][1], at(...nodes[output][2]), size]] : [], radius);
    });
  };
  const seeds = { name: "Semillas", steps: [
    [7, (b) => (b.previous.length ? "Cada bloque depende del anterior: su salida y su cadena entran en HMAC y producen la cadena nueva." : "Es el primer bloque, así que la cadena nace de los bytes de la cabecera."), drawSeeds(0)],
    [5, "La cadena da un dominio que solo sirve para este bloque.", drawSeeds(1)],
    [5, "Del dominio salen tres semillas. La primera creará los alfabetos.", drawSeeds(2)],
    [5, "La segunda creará la matriz.", drawSeeds(3)],
    [5, "La tercera creará las máscaras y los giros de las 12 rondas.", drawSeeds(4)],
  ] };

  // Alphabets. The board has one square per value: the row is its first hexadecimal digit and the column the second.
  const board = (r, c) => [(narrow ? 308 : 306) + (c - 7.5) * 33, (narrow ? 396 : 358) + (r - 7.5) * 33];
  /* Where a value is after `s` of the twelve steps. Each step swaps its two digits and then changes the first one. */
  function wander(path, s) {
    const n = Math.min(path.length - 2, Math.floor(s)), v = s - n, [l, r] = path[n], next = path[n + 1];
    return v < 0.5 ? between([l, r], [r, l], part(v, 0, 0.5)) : between([r, l], next, part(v, 0.5, 1));
  }
  function drawBoard(where, alpha) {
    for (let n = 0; n < 16; n++) {
      const digit = n.toString(16).toUpperCase(), [x] = board(0, n), [left, y] = board(n, 0);
      write(digit, x, board(0, 0)[1] - 25, 13, DIM);
      write(digit, left - 25, y, 13, DIM);
    }
    for (let value = 0; value < 256; value++) tile(board(...where(value)), 30, value, { alpha });
  }
  const spot = (index) => [index >> 4, index & 15];
  function drawDigits(k, b, own = null) {
    b.positions.forEach((item, i) => {
      const digit = i === k ? own : i < k !== b.inverse;
      if (digit === null) tile(home28(i), 35, null, { ring: ACCENT });
      else if (digit) number(home28(i), 35, item.digit);
      else tile(home28(i), 35, b.plain[i]);
    });
  }
  const side = () => (narrow ? 300 : 890);
  /* The two digits of the byte, and the bits that change one of them. */
  function drawNibbles(position, path, s, detail) {
    const n = Math.min(11, Math.floor(s)), v = s - n, [l, r] = path[n], [a] = path[n + 1];
    const x = side(), y = narrow ? 720 : 150, box = narrow ? 58 : 78, swap = part(v, 0, 0.5), change = part(v, 0.5, 1);
    const show = (value, offset, lift, ring) => tile([x + offset, y + lift], box, value * 17, { label: value.toString(16).toUpperCase(), ring });
    show(l, mix(-60, 60, swap), -Math.sin(swap * Math.PI) * 34, false);
    show(change > 0.8 ? a : r, mix(60, -60, swap), Math.sin(swap * Math.PI) * 34, change > 0 ? ACCENT : false);
    write(`Paso ${n + 1} de 12`, x, y - box * 0.95, 18, DIM);
    if (!detail || v < 0.5) return;
    const key = parseInt(position.keys[11 - n], 16), height = narrow ? 24 : 46, cells = narrow ? 20 : 34;
    [["mitad que cambia", r], ["⊕ 7 × la otra", (l * 7) & 15], ["⊕ clave", key], ["⊕ 2 × la otra", (l << 1) & 15], ["⊕ la otra ÷ 2", l >> 1], ["= resultado", a]].forEach(([name, value, last = name[0] === "="], k) => {
      const shown = part(change, k * 0.13, k * 0.13 + 0.2), top = y + (narrow ? 52 : 95) + k * height;
      g.globalAlpha = shown;
      write(name, x + 5, top, narrow ? 15 : 19, last ? ACCENT : INK, "right");
      for (let bit = 0; bit < 4; bit++) {
        g.globalAlpha = shown;
        g.fillStyle = (value >> (3 - bit)) & 1 ? (last ? ACCENT : "#dbe8ef") : EMPTY;
        g.fillRect(x + 25 + bit * (cells + 5), top - cells / 2, cells, cells);
      }
      g.globalAlpha = 1;
    });
  }
  function drawRuler({ index: x, shift: p }, first, second) {
    const left = narrow ? 45 : 650, y = narrow ? 800 : 440;
    g.fillStyle = EMPTY;
    g.fillRect(left, y, 510, 44);
    g.fillStyle = KEYS.I;
    g.fillRect(left, y, x * first, 44);
    g.fillStyle = KEYS.W;
    g.fillRect(left + x, y, p * second, 44);
    [0, 255, 510].forEach((value) => write(String(value), left + value, y + 62, 15, DIM));
    if (first > 0.6) write(`x = ${x}`, left + x / 2, y - 22, 24, KEYS.I);
    if (second > 0.6) write(`p = ${p}`, left + x + p / 2, y - (Math.abs(p + x) < 170 ? 52 : 22), 24, KEYS.W);
    return [left + x + p, y + 22];
  }
  function drawEntering(u, b) {
    const value = b.plain[0], own = spot(value), t = part(u, 0.4, 0.75);
    drawDigits(0, b, t > 0 ? null : false);
    drawBoard(spot, 0.85 * part(u, 0, 0.3));
    if (t > 0) fly(home28(0), board(...own), t, [35, 42], value, { ring: true, trail: "#fff" });
    if (t < 1) return;
    stroke([[board(0, 0)[0] - 18, board(own[0], 0)[1]], board(...own)], "#fff", 3, 0.8);
    stroke([[board(0, own[1])[0], board(0, 0)[1] - 18], board(...own)], "#fff", 3, 0.8);
    tile(board(...own), 42, value, { ring: true });
    const [l, r] = own.map((digit) => digit.toString(16).toUpperCase()), x = side(), y = narrow ? 740 : 290;
    tile([x, y], 100, value, { ring: true });
    write(`fila ${l}, columna ${r}`, x, y + 85, 26);
  }
  const drawMixing = (from, to) => (u, b) => {
    const [position] = b.positions, path = position.paths[b.plain[0]], s = mix(from, to, u);
    drawDigits(0, b);
    drawBoard((value) => wander(position.paths[value], s), 0.85);
    const here = board(...wander(path, s));
    stroke([...path.slice(0, Math.floor(s) + 1).map((point) => board(...point)), here], "#fff", 2, 0.55);
    tile(here, 42, b.plain[0], { ring: true });
    drawNibbles(position, path, s, to - from < 1);
  };
  function drawFound(u, b) {
    const [position] = b.positions, [r, c] = spot(position.index), grown = part(u, 0.45, 0.85);
    drawDigits(0, b);
    drawBoard((value) => spot(position.cells[value]), 0.85);
    for (let n = 0; n <= position.index * grown; n++) {
      const [x, y] = board(...spot(n));
      g.strokeStyle = KEYS.I;
      g.lineWidth = 2;
      g.strokeRect(x - 15, y - 15, 30, 30);
    }
    tile(board(r, c), 42, b.plain[0], { ring: true });
    write(`${r} filas de 16 + ${c} = casilla ${position.index}`, side(), narrow ? 720 : 290, narrow ? 24 : 28);
    drawRuler(position, grown, 0);
  }
  function drawShift(u, b) {
    const [position] = b.positions, from = board(...spot(position.shift)), grown = part(u, 0.45, 0.8);
    drawDigits(0, b);
    drawBoard((value) => spot(position.cells[value]), 0.85);
    tile(board(...spot(position.index)), 42, b.plain[0], { ring: KEYS.I });
    tile(from, 42, position.alphabet[position.shift], { ring: KEYS.W });
    const end = drawRuler(position, 1, grown), t = part(u, 0.15, 0.45);
    if (t > 0 && t < 1) fly(from, [end[0] - position.shift, end[1]], t, 42, position.alphabet[position.shift], { ring: KEYS.W, trail: KEYS.W });
    if (grown === 1) number(end, 50, position.digit, { ring: true });
  }
  function drawLeaving(u, b) {
    const t = part(u, 0.1, 0.8), [position] = b.positions;
    drawDigits(0, b, t === 1 ? true : null);
    drawBoard((value) => spot(position.cells[value]), mix(0.85, 0.4, u));
    const end = drawRuler(position, 1, 1);
    if (t < 1) fly(end, home28(0), t, [50, 35], position.digit >> 1, { label: String(position.digit), ring: true, trail: "#fff" });
  }
  /* The remaining positions: the same board rearranged into the next alphabet. */
  const drawNext = (k) => (u, b) => {
    const position = b.positions[k], previous = k === 1 && b.inverse ? null : b.positions[k - 1].cells;
    const morph = part(u, 0, 0.35), w = clamp((u - 0.35) / 0.65), v = b.inverse ? 1 - w : w;
    const drop = part(v, 0, 0.25), leave = part(v, 0.75, 1), cell = board(...spot(position.index));
    const rest = u < 0.35;
    drawDigits(k, b, rest ? b.inverse : v <= 0 ? false : v >= 1 ? true : null);
    drawBoard((value) => between(previous ? spot(previous[value]) : spot(value), spot(position.cells[value]), morph), 0.8);
    if (rest) return;
    if (v > 0) fly(home28(k), cell, drop, [35, 42], b.plain[k], { ring: true, trail: "#fff" });
    if (v > 0.25) tile(board(...spot(position.shift)), 42, position.alphabet[position.shift], { ring: KEYS.W });
    const end = drawRuler(position, part(v, 0.25, 0.5), part(v, 0.5, 0.75));
    if (v > 0.75 && v < 1) fly(end, home28(k), leave, [50, 35], position.digit >> 1, { label: String(position.digit), ring: true, trail: "#fff" });
  };
  const nextAlphabets = (text) => Array.from({ length: 27 }, (_, n) => [n < 2 ? 5 : 1.4, (b) => text(n + 2, b.positions[n + 1]), drawNext(n + 1)]);

  // Long numbers, 32 bytes each
  const lead = (values) => { const i = values.findIndex(Boolean); return i < 0 ? 32 : i; };
  const lane = (n) => (i) => place(i, narrow ? 16 : 32, 36, W / 2, (narrow ? [230, 390, 550] : [215, 315, 415])[n]);
  function drawNumber(values, at, size, alpha = 1) {
    const first = lead(values);
    values.forEach((value, i) => tile(at(i), size, i < first ? null : value, { alpha: i < first ? alpha * 0.35 : alpha }));
  }
  /* Adds (or subtracts) column by column from the right. The amber 1 is what each column carries over. */
  function drawColumns(u, X, Y, Z, at, size, sign = 1) {
    const first = Math.min(31, lead(X), lead(Y), lead(Z)), column = 31 - Math.floor(clamp(u) * (32 - first)), carries = [];
    for (let i = 31, carry = 0; i >= 0; i--) {
      carries[i] = carry;
      const total = X[i] + sign * (Y[i] + carry);
      carry = Number(sign > 0 ? total > 255 : total < 0);
    }
    drawNumber(X, at[0], size);
    drawNumber(Y, at[1], size);
    Z.forEach((value, i) => tile(at[2](i), size, i > column && i >= first ? value : null, { alpha: i >= first ? 1 : 0.35 }));
    if (u <= 0 || column < first) return "";
    tile(at[0](column), size + 5, X[column], { ring: true });
    tile(at[1](column), size + 5, Y[column], { ring: true });
    tile(at[2](column), size + 5, Z[column], { ring: ACCENT });
    if (carries[column]) {
      const [x, y] = at[0](column);
      tile([x, y - size * 0.95], size * 0.8, null, { label: "1", ring: KEYS.W });
    }
    const symbol = sign > 0 ? "+" : "−";
    return `${hex(X[column])} ${symbol} ${hex(Y[column])}${carries[column] ? ` ${symbol} 1` : ""} = ${hex(Z[column])}${column && carries[column - 1] ? ", y llevo 1" : ""}`;
  }
  const ZERO = new Uint8Array(32);
  const drawPacking = (k) => (u, b) => {
    const { digit } = b.positions[k], before = k ? b.packing[k - 1] : ZERO, after = b.packing[k], product = b.products[k];
    b.positions.forEach((item, i) => { if (i > k) number(home28(i), 35, item.digit); else tile(home28(i), 35, null, { alpha: 0.5 }); });
    const pod = [W / 2, narrow ? 145 : 120], enter = part(u, 0, 0.16), rise = part(u, 0.88, 1);
    if (rise > 0) return row(after, (i) => between(lane(2)(i), lane(0)(i), rise), 33, (i) => ({ alpha: i < lead(after) ? 0.35 : 1 }));
    const drop = part(u, 0.18, 0.34), end = lane(1);
    write("D", W / 2, lane(0)(0)[1] - 30, 17, DIM);
    const said = drawColumns(clamp((u - 0.38) / 0.46), before, drop === 1 ? product : ZERO, after, [lane(0), end, lane(2)], 33);
    if (drop > 0 && drop < 1) product.forEach((value, i) => { if (i >= lead(product)) fly(pod, end(i), drop, [10, 33], value); });
    fly(home28(k), pod, enter, [35, 54], digit >> 1, { label: String(digit), ring: true, trail: "#fff" });
    if (enter === 1) write(`× 511${power(k)}`, pod[0] + 36, pod[1], 28, ACCENT, "left");
    write(said, W / 2, lane(2)(31)[1] + 62, 32, INK, "center", true);
  };
  /* Long division by 511: the remainder travels from left to right and ends as one of the sums. */
  const drawDivision = (k) => (u, b) => {
    const before = k ? b.packing[k - 1] : b.determinant, quotient = b.packing[k], first = Math.min(31, lead(before));
    b.positions.forEach((item, i) => { if (i < k) number(home28(i), 35, item.digit); else tile(home28(i), 35, null, { alpha: 0.5 }); });
    const rise = part(u, 0.9, 1);
    if (rise > 0) {
      number(home28(k), 35, b.positions[k].digit, { ring: true });
      return row(quotient, (i) => between(lane(2)(i), lane(0)(i), rise), 33, (i) => ({ alpha: i < lead(quotient) ? 0.35 : 1 }));
    }
    const walk = clamp(u / 0.76) * (32 - first), column = Math.min(31, first + Math.floor(walk)), v = walk - Math.floor(walk);
    let rest = 0, before511 = 0;
    for (let i = first; i <= column; i++) { before511 = rest; rest = (rest * 256 + before[i]) % 511; }
    const over = u >= 0.76;
    write("D", W / 2, lane(0)(0)[1] - 30, 17, DIM);
    write("D ÷ 511", W / 2, lane(2)(0)[1] - 30, 17, DIM);
    drawNumber(before, lane(0), 33);
    quotient.forEach((value, i) => tile(lane(2)(i), 33, i < column || over ? value : null, { alpha: i < lead(quotient) ? 0.35 : 1 }));
    if (over) return fly(lane(1)(31), home28(k), part(u, 0.78, 0.89), [46, 35], rest >> 1, { label: String(rest), ring: KEYS.W, trail: KEYS.W });
    tile(lane(0)(column), 40, before[column], { ring: true });
    const from = lane(1)(Math.max(first, column - 1)), to = lane(1)(column), slide = part(v, 0, 0.35);
    number(Math.abs(from[1] - to[1]) > 1 ? to : between(from, to, slide), 46, v < 0.6 ? before511 : rest, { ring: KEYS.W });
    write(`${before511} × 256 + ${before[column]} = ${quotient[column]} × 511 + ${rest}`, W / 2, lane(2)(31)[1] + 62, narrow ? 24 : 32, INK, "center", true);
  };
  const moveD = (u, b) => {
    b.positions.forEach((item, i) => tile(home28(i), 35, null, { alpha: 0.5 * (1 - u) }));
    row(b.determinant, (i) => between(lane(0)(i), home32(i), part(u, 0.1, 0.9)), 33);
  };

  // Matrix. Its four entries are numbers of 32 bytes, each drawn as 4 rows of 8.
  const MATRIX = [300, 222, 28];
  const entry = (q) => grid(8, MATRIX[2], MATRIX[0] + (q % 2 ? 1 : -1) * 124, MATRIX[1] + (q > 1 ? 1 : -1) * 66 + (narrow ? 22 : 0));
  const OPERATIONS = [
    [["seed"], ["×", "b", "c", "bc"], ["+", "D", "bc", "sum"], ["×", "a", "inv", "one"], ["×", "sum", "inv", "d"], ["×", "a", "d", "ad"], ["−", "ad", "bc", "D"], ["leave"]],
    [["seed"], ["×", "a", "d", "ad"], ["×", "b", "c", "bc"], ["−", "ad", "bc", "D"]],
  ];
  const TITLES = { a: "a", b: "b", c: "c", d: "d", D: "D", bc: "b × c", sum: "D + b × c", inv: "a⁻¹", one: "1", ad: "a × d" };
  const SHELF = [["bc", "sum", "inv", "ad"], ["ad", "bc"]];
  function whereIs(name, b) {
    if (name === "D") return home32;
    if (name.length === 1) return entry("abcd".indexOf(name));
    const n = SHELF[Number(b.inverse)].indexOf(name);
    return narrow ? (i) => [165 + i * 9, 885 + n * 13] : (i) => [84 + i * 14.5, 430 + n * 54];
  }
  const table = () => (narrow ? [300, 440, 13] : [890, 118, 13]);
  /* Long multiplication. Each row is the first number times one byte of the second, moved one place to the left. */
  function drawProduct(u, left, right, result, b) {
    const X = b.numbers[left], Y = b.numbers[right], Z = b.numbers[result], [cx, top, p] = table();
    const at = (j, i) => [cx + (i - 15.5) * p, top + j * p], end = (i) => [cx + (i - 15.5) * p, top + 32 * p + 18];
    const key = `${left}×${right}`, rows = (b.rows[key] ??= Array.from({ length: 32 }, (_, j) => toBytes((big(X) * BigInt(Y[31 - j])) << BigInt(8 * j))));
    const enter = part(u, 0, 0.14), done = clamp((u - 0.16) / 0.5) * 32, fall = part(u, 0.7, 0.84), leave = part(u, 0.9, 1);
    if (leave < 1) {
      X.forEach((value, i) => fly(whereIs(left, b)(i), [at(0, i)[0], top - 20], enter, [14, p - 1], value));
      Y.forEach((value, i) => fly(whereIs(right, b)(i), [cx + 16 * p + 16, at(31 - i, 0)[1]], enter, [14, p - 1], value, { ring: enter === 1 && 31 - i === Math.floor(done) }));
      write(TITLES[left], cx, top - 40, 20, KEYS.I);
      write(TITLES[right], cx + 16 * p + 46, top + 15.5 * p, 20, KEYS.W);
    }
    if (fall < 1) {
      rows.forEach((values, j) => {
        const fresh = clamp(done - j);
        if (fresh > 0) for (let i = 0; i < 32 - j; i++) tile(between(at(j, i), end(i), fall), p - 1, values[i], { alpha: fresh * (1 - fall * 0.7) });
      });
    }
    const target = result === "one" ? end : whereIs(result, b);
    if (fall > 0) Z.forEach((value, i) => fly(end(i), target(i), leave, [p - 1, result === "d" ? 26 : result === "one" ? p - 1 : narrow ? 8 : 13], value, { alpha: fall }));
    if (fall === 1 && leave < 1) write(result === "one" ? "El resultado es 1" : `= ${TITLES[result]}`, cx, top + 32 * p + 44, 22, ACCENT);
  }
  const drawMatrix = (n) => (u, b) => {
    const list = OPERATIONS[Number(b.inverse)], [kind, left, right, result] = list[n], [x, , pitch] = MATRIX, y = MATRIX[1] + (narrow ? 22 : 0);
    const known = new Set([b.inverse ? "d" : "D", ...(n ? ["a", "b", "c"] : []), ...list.slice(0, n).map((item) => item[3]).filter(Boolean)]);
    if (!b.inverse && n > 2) known.add("inv");
    const active = [left, right];
    for (const way of [-1, 1]) stroke([[x + way * 236, y - 128], [x + way * 248, y - 128], [x + way * 248, y + 128], [x + way * 236, y + 128]], INK, 4);
    [..."abcd"].forEach((name, q) => {
      const at = entry(q), shown = known.has(name) && !(kind === "leave" && name === "d"), [ex, ey] = [x + (q % 2 ? 1 : -1) * 270, y + (q > 1 ? 1 : -1) * 66];
      write(name, ex, ey, 28, active.includes(name) ? "#fff" : ACCENT);
      for (let i = 0; i < 32; i++) tile(at(i), pitch - 2, shown ? b.numbers[name][i] : null, { alpha: !shown ? 0.6 : kind === "seed" || active.includes(name) ? 1 : 0.5 });
      if (!shown && kind !== "seed" && name === "d" && kind !== "leave") write("?", x + 124, y + 66, 60, KEYS.W);
    });
    // The two diagonals of the determinant.
    if (kind === "×" && "ab".includes(left) && "cd".includes(right)) {
      const from = left === "a" ? -1 : 1;
      stroke([[x + from * 124, y - 66], [x - from * 124, y + 66]], left === "a" ? KEYS.I : KEYS.M, 6, 0.6);
    }
    SHELF[Number(b.inverse)].forEach((name) => {
      if (!known.has(name)) return;
      const at = whereIs(name, b);
      b.numbers[name].forEach((value, i) => tile(at(i), narrow ? 8 : 13, value, { alpha: active.includes(name) ? 1 : 0.6 }));
      write(TITLES[name], narrow ? 150 : at(0)[0] - 8, at(0)[1] - (narrow ? 0 : 21), narrow ? 12 : 16, active.includes(name) ? "#fff" : DIM, narrow ? "right" : "left");
    });
    if (known.has("D") && kind !== "leave") row(b.determinant, home32, 33, () => ({ alpha: active.includes("D") || result === "D" || kind === "seed" ? 1 : 0.5 }));
    if (kind === "seed") {
      const seed = grid(8, 32, narrow ? 300 : 890, narrow ? 560 : 222);
      write("semilla de la matriz", seed(0)[0] + 112, seed(0)[1] - 34, 18, DIM);
      row(b.seeds[2], seed, 30);
      "abc".split("").forEach((name, q) => b.numbers[name].forEach((value, i) => {
        const t = part(u, 0.15 + q * 0.17 + i * 0.004, 0.42 + q * 0.17 + i * 0.004);
        if (t > 0) fly(seed(i), entry(q)(i), t, [30, 26], value);
      }));
      if (b.inverse) row(b.matrix[3], (i) => between(home32(i), entry(3)(i), part(u, 0.02, 0.25)), 30);
    } else if (kind === "×") drawProduct(u, left, right, result, b);
    else if (kind === "leave") row(b.matrix[3], (i) => between(entry(3)(i), home32(i), part(u, 0.1, 0.9)), 30);
    else {
      const lanes = [0, 1, 2].map((k) => grid(16, 33, narrow ? 300 : 890, (narrow ? 470 : 175) + k * 125)), enter = part(u, 0, 0.14), leave = part(u, 0.84, 0.96);
      const [X, Y, Z] = [left, right, result].map((name) => b.numbers[name]), sign = kind === "+" ? 1 : -1;
      if (enter < 1) [[X, left], [Y, right]].forEach(([values, name], k) => values.forEach((value, i) => fly(whereIs(name, b)(i), lanes[k](i), enter, [14, 30], value)));
      else {
        const said = drawColumns(clamp((u - 0.16) / 0.6), X, Y, Z, lanes, 30, sign);
        write(said, lanes[2](7)[0] + 16, lanes[2](31)[1] + 48, 28, INK, "center", true);
        [TITLES[left], `${kind} ${TITLES[right]}`, `= ${TITLES[result]}`].forEach((name, k) => write(name, lanes[k](7)[0] + 16, lanes[k](0)[1] - 29, 18, k < 2 ? DIM : ACCENT));
      }
      if (leave > 0) Z.forEach((value, i) => fly(lanes[2](i), whereIs(result, b)(i), leave, [30, result === "D" ? 33 : 13], value, { ring: result === "D" && leave === 1 ? GOOD : false }));
    }
  };

  // Rounds. The 32 bytes form a wheel; outside it, each one has its mask.
  const hub = () => (narrow ? [300, 305] : [318, 320]);
  const wheel = (i, radius = narrow ? 238 : 250, turn = 0) => {
    const angle = ((i + turn) * Math.PI) / 16 - Math.PI / 2, [x, y] = hub();
    return [x + Math.cos(angle) * radius, y + Math.sin(angle) * radius];
  };
  const rim = (i) => wheel(i, narrow ? 284 : 300);
  function partial(round, pass, done, inverse) {
    const from = round.states[inverse ? pass + 1 : pass], to = round.states[inverse ? pass : pass + 1];
    return from.map((value, i) => ((pass ? 31 - i : i) < done ? to[i] : value));
  }
  function drawWheel(state, round, pass, { turn = 0, focus = -1, masks = 1 } = {}) {
    if (pass < 2) round.passes[pass].masks.forEach((value, i) => tile(rim(i), 23, value, { alpha: masks * (focus < 0 || i === focus ? 0.95 : 0.4) }));
    state.forEach((value, i) => tile(wheel(i, undefined, turn), i === focus ? 48 : 41, value, { ring: i === focus }));
  }
  /* One line per round: how the 32 bytes have changed up to now. */
  function drawEvolution(n, now, b) {
    const width = 16, height = narrow ? 21 : 36, left = narrow ? 52 : 676, top = narrow ? 640 : 96;
    write("Estado después de cada ronda", left + 16 * width, top - (narrow ? 24 : 46), 18, DIM);
    const states = b.rounds.slice(0, n).map((round) => round.states[b.inverse ? 0 : 3]);
    [b.rounds[0].states[b.inverse ? 3 : 0], ...states, now].forEach((state, r) => {
      if (!state) return;
      const current = state === now, y = top + r * height;
      write(r ? String(b.rounds[r - 1].round + 1) : "inicio", left - 10, y, 14, current ? ACCENT : DIM, "right");
      state.forEach((value, i) => {
        g.fillStyle = colours[value];
        g.fillRect(left + i * width, y - height / 2 + 2, width - 1, height - 4);
      });
      if (current) {
        g.strokeStyle = ACCENT;
        g.lineWidth = 2;
        g.strokeRect(left - 2, y - height / 2, 32 * width + 3, height);
      }
    });
  }
  /* One byte through the round: it takes its neighbour, its mask, its position and the round, and the sum crosses the board S. */
  function drawOperation(t, op, pass, b) {
    const [cx, cy] = hub(), slot = (k) => [cx + (k - 2.5) * 56, cy - 100], cell = ([r, c]) => [cx + (c - 7.5) * 13, cy + 48 + (r - 7.5) * 13];
    const beside = pass ? op.i + 1 : op.i - 1;
    const terms = [[op.input, wheel(op.i), "byte"], [op.neighbour, beside < 0 || beside > 31 ? [cx, cy] : wheel(beside), beside < 0 || beside > 31 ? "inicio" : "vecino"], [op.mask, rim(op.i), "máscara"], [op.done, [cx - 60, cy + 180], "posición"], [op.round, [cx + 60, cy + 180], "ronda"]];
    for (let value = 0; value < 256; value++) tile(cell(spot(value)), 12, value, { alpha: 0.28 });
    write("tablero S", cx, cy + 167, 14, DIM);
    terms.forEach(([value, from, name], k) => {
      const enter = part(t, k * 0.05, 0.14 + k * 0.05);
      if (enter > 0) fly(from, slot(k), enter, [38, 42], value, { trail: "#fff" });
      if (enter === 1) write(name, slot(k)[0], slot(k)[1] + 31, 12, DIM);
      if (enter === 1) write(k < 4 ? "+" : "=", slot(k)[0] + 28, slot(k)[1], 20, ACCENT);
    });
    const path = op.path, [first, last] = [path[0], path.at(-1)], s = clamp((t - 0.52) / 0.3) * 12, drop = part(t, 0.42, 0.51), leave = part(t, 0.86, 1);
    if (t > 0.36) tile(slot(5), 46, op.mixed, { ring: ACCENT });
    if (t > 0.36) write("suma", slot(5)[0], slot(5)[1] + 31, 12, DIM);
    if (drop > 0 && drop < 1) fly(slot(5), cell(first), drop, [46, 24], op.mixed, { trail: "#fff" });
    if (drop < 1) return;
    const here = cell(wander(path, s));
    stroke([...path.slice(0, Math.floor(s) + 1).map(cell), here], "#fff", 2, 0.8);
    const value = s >= 12 ? op.output : op.mixed;
    if (leave < 1) tile(here, 26, value, { ring: true, label: s > 0 && s < 12 ? "" : undefined });
    if (leave > 0) fly(cell(last), wheel(op.i), leave, [26, 48], op.output, { ring: true, trail: "#fff" });
  }
  function drawOne(pass, done) {
    return (u, b) => {
      const [round] = b.rounds, op = operation(round, pass, done), t = b.inverse ? 1 - u : u;
      op.path = substitute(op.mixed, op.keys, false);
      const state = partial(round, pass, done + Number(u >= 1), b.inverse);
      drawWheel(state, round, pass, { focus: op.i });
      drawOperation(t, op, pass, b);
      drawEvolution(0, state, b);
    };
  }
  function drawPass(n, pass, from, u, b) {
    const round = b.rounds[n], done = Math.min(32, from + Math.floor(u * (33 - from))), state = partial(round, pass, done, b.inverse), [cx, cy] = hub();
    const op = done < 32 ? operation(round, pass, done) : null;
    drawWheel(state, round, pass, { focus: op?.i ?? -1 });
    if (op) {
      stroke([rim(op.i), [cx, cy]], KEYS.W, 2, 0.6);
      const beside = pass ? op.i + 1 : op.i - 1;
      if (beside >= 0 && beside < 32) stroke([wheel(beside), [cx, cy]], "#fff", 2, 0.6);
      tile([cx - 60, cy], 60, op.input, { ring: true });
      write("→", cx, cy, 34, ACCENT);
      tile([cx + 60, cy], 60, op.output, { ring: true });
      if (b.inverse) { tile([cx - 60, cy], 60, op.output, { ring: true }); tile([cx + 60, cy], 60, op.input, { ring: true }); }
    }
    write(`ronda ${round.round + 1} · vuelta ${pass + 1}`, cx, cy - 70, 22, DIM);
    drawEvolution(n, state, b);
  }
  function drawTurn(n, u, b) {
    const round = b.rounds[n], from = round.states[b.inverse ? 3 : 2], t = part(u, 0.1, 0.85), [cx, cy] = hub();
    drawWheel(from, round, 2, { turn: (b.inverse ? 1 : -1) * round.turn * t });
    write(`${round.turn}`, cx, cy - 12, 70, ACCENT);
    write(round.turn === 1 ? "posición" : "posiciones", cx, cy + 40, 22, DIM);
    drawEvolution(n, t === 1 ? round.states[b.inverse ? 2 : 3] : from, b);
  }
  const drawRound = (n) => (u, b) => {
    const order = b.inverse ? [2, 1, 0] : [0, 1, 2], k = Math.min(2, Math.floor(u * 3)), v = u * 3 - k, pass = order[k];
    if (pass === 2) drawTurn(n, v, b);
    else drawPass(n, pass, 0, v, b);
  };
  const drawWheelStart = (u, b) => {
    const [round] = b.rounds, state = round.states[b.inverse ? 3 : 0], seed = grid(8, 26, ...hub()), out = part(u, 0.5, 0.95);
    state.forEach((value, i) => fly(home32(i), wheel(i), part(u, i * 0.006, 0.32 + i * 0.006), [33, 41], value, { bend: 0 }));
    row(b.seeds[3], seed, 24, () => ({ alpha: part(u, 0.3, 0.45) * (1 - part(u, 0.85, 1)) }));
    const masks = round.passes[b.inverse ? 1 : 0].masks;
    if (out > 0) masks.forEach((value, i) => fly(seed(i), rim(i), out, [24, 23], value));
    if (u > 0.4) write("semilla de las rondas", hub()[0], hub()[1] - 75, 17, DIM);
    drawEvolution(0, state, b);
  };
  const drawWheelEnd = (u, b) => {
    const state = b.rounds[11].states[b.inverse ? 0 : 3];
    state.forEach((value, i) => fly(wheel(i), home32(i), part(u, 0.1 + i * 0.006, 0.6 + i * 0.006), [41, 33], value, { bend: 0 }));
    drawEvolution(11, state, b);
  };

  // The whole file: two halves, 128 real bytes of each
  const half = (n) => (narrow ? grid(16, 16, n ? 452 : 148, 112, 128) : grid(16, 27, n ? 975 : 225, 150, 128));
  const cellSize = () => (narrow ? 15 : 25);
  const own = (b) => [Number(b.encoded_offset >= b.size / 2), Math.floor(((b.encoded_offset % (b.size / 2)) * 128) / (b.size / 2))];
  function drawHalves(state, b, alpha = () => 1) {
    const [side, cell] = own(b);
    state.forEach((value, i) => tile(half(i >> 7)(i & 127), cellSize(), value, { alpha: alpha(i) }));
    [0, 1].forEach((n) => write(`mitad ${n + 1}`, half(n)(7)[0] + cellSize() / 2, half(n)(0)[1] - (narrow ? 20 : 25), 17, DIM));
    const [x, y] = half(side)(cell);
    g.strokeStyle = KEYS.W;
    g.lineWidth = 4;
    g.strokeRect(x - cellSize() / 2 - 2, y - cellSize() / 2 - 2, cellSize() + 4, cellSize() + 4);
    return [x, y];
  }
  const zoom = (n) => (i) => place(i, narrow ? 16 : 32, 36, W / 2, (narrow ? [420, 550, 680] : [350, 430, 510])[n]);
  function lens([x, y]) {
    const top = zoom(0)(0)[1] - 22, edge = narrow ? 288 : 576;
    for (const way of [-1, 1]) stroke([[x + way * cellSize() / 2, y + cellSize() / 2], [W / 2 + way * edge, top]], KEYS.W, 2, 0.45);
  }
  function drawGathering(u, b) {
    if (b.picture.length < 2) return pending("El motor está reuniendo los demás bloques");
    const spotAt = drawHalves(b.picture[0], b, (i) => part(u, 0.35 + (i & 127) * 0.003, 0.55 + (i & 127) * 0.003)), t = part(u, 0.05, 0.4);
    b.stored.forEach((value, i) => fly(home32(i), zoom(0)(i), t, 33, value));
    if (t === 1) lens(spotAt);
    if (t === 1) write("tu bloque", W / 2, zoom(0)(31)[1] + 40, 20, KEYS.W);
  }
  const drawFeistel = (k) => (u, b) => {
    const { inverse } = b, r = inverse ? 6 - k : k;
    if (b.picture.length < r + 2) return pending(`El motor aún no ha terminado la ronda ${r + 1} de 7`);
    const [from, to] = inverse ? [r + 1, r] : [r, r + 1], old = b.picture[from], next = b.picture[to], changed = r % 2, centre = narrow ? [300, 275] : [600, 150];
    const wave = (i) => part(u, 0.66 + (i & 127) * 0.0008, 0.74 + (i & 127) * 0.0008), start = half(1 - changed), end = half(changed);
    const spotAt = drawHalves(old.map((value, i) => (wave(i) > 0.5 ? next[i] : value)), b);
    const source = [...old.slice((1 - changed) * 128, (1 - changed) * 128 + 128)], mask = source.map((_, i) => old[changed * 128 + i] ^ next[changed * 128 + i]);
    hash(u * 0.92, [[source, start, cellSize()]], centre, KEYS.W, [], narrow ? 40 : 56);
    // The mask comes out with the shape of the other half and is applied byte by byte.
    mask.forEach((value, i) => { const t = part(u, 0.44 + i * 0.0008, 0.64 + i * 0.0008); if (t > 0 && wave(i) < 1) fly(centre, end(i), t, [4, cellSize()], value, { ring: t === 1 && "#fff", alpha: 1 - wave(i) * 0.5 }); });
    lens(spotAt);
    const before = b.mix[from], after = b.mix[to], moves = changes(b, r), list = [...before.keys()].filter(moves), fall = part(u, 0.74, 0.9);
    row(before, zoom(0), 33);
    if (!list.length) {
      before.forEach((value, i) => { const t = part(u, 0.04 + i * 0.006, 0.26 + i * 0.006); if (t > 0 && t < 1) fly(zoom(0)(i), centre, t, [33, 5], value); });
      write("Tu bloque entra en HMAC junto con el resto de su mitad. Él no cambia.", W / 2, zoom(1)(0)[1] + 20, narrow ? 16 : 24, DIM);
      return;
    }
    const size = u > 0.44 ? 33 : 0;
    list.forEach((i) => {
      const t = part(u, 0.44 + i * 0.004, 0.64 + i * 0.004);
      if (t > 0) fly(centre, zoom(1)(i), t, [4, size], before[i] ^ after[i]);
      tile(zoom(2)(i), 33, fall > i / 33 ? after[i] : null, { ring: i === list[0] && fall === 1 });
    });
    write("⊕ máscara", W / 2, zoom(1)(0)[1] - 27, 17, DIM);
    write("=", W / 2, zoom(2)(0)[1] - 27, 20, DIM);
    if (fall < 1) return;
    const [x, z] = [before[list[0]], after[list[0]]], y = zoom(2)(31)[1] + 48, pitch = narrow ? 19 : 24;
    [[x, -1], [x ^ z, 0], [z, 1]].forEach(([value, column]) => {
      const cx = W / 2 + column * (narrow ? 195 : 250);
      for (let bit = 0; bit < 8; bit++) {
        g.fillStyle = (value >> (7 - bit)) & 1 ? (column > 0 ? ACCENT : INK) : EMPTY;
        g.fillRect(cx + (bit - 4) * pitch, y - 10, pitch - 3, 20);
      }
      if (column < 1) write(column ? "⊕" : "=", cx + (narrow ? 97 : 125), y, 22, ACCENT);
    });
  };

  // The finished file, with its parts in the order they are written
  function strip() {
    const pitch = narrow ? 4 : 8, gap = narrow ? 8 : 14, columns = [21, 8, 2, 32, 32, 16, 16];
    let x = (W - columns.reduce((sum, count) => sum + count * pitch, 0) - 6 * gap) / 2;
    return columns.map((count) => {
      const middle = x + (count * pitch) / 2;
      x += count * pitch + gap;
      return { at: grid(count, pitch, middle, narrow ? 95 : 95, count * 4), x: middle, size: pitch - 1 };
    });
  }
  const pieces = (b) => [b.prefix.slice(0, 84), b.prefix.slice(84, 116), b.prefix.slice(116), b.picture[7].slice(128), b.picture[7].slice(0, 128), b.seals[1][1], b.seals[2][1]];
  const NAMES = ["cabecera", "sello", "tamaño", "mitad 2", "mitad 1", "sello", "sello"];
  function drawStrip(b, missing = []) {
    const parts = strip(), values = pieces(b);
    parts.forEach(({ at, x, size }, n) => {
      values[n].forEach((value, i) => tile(at(i), size, missing.includes(n) ? null : value));
      if (!narrow || n === 0 || n === 3 || n === 4) write(NAMES[n], x, 95 + 2 * (size + 1) + 16, narrow ? 12 : 15, DIM);
    });
    return [parts, values];
  }
  const ready = (b) => b.seals.length && b.picture.length > 7;
  function drawJoin(u, b) {
    if (!ready(b)) return pending("El motor aún está sellando el archivo");
    const parts = strip(), shown = part(u, 0.65, 0.95);
    b.picture[7].forEach((value, i) => fly(half(i >> 7)(i & 127), parts[i < 128 ? 4 : 3].at(i & 127), part(u, 0.1 + (i & 127) * 0.002, 0.5 + (i & 127) * 0.002), [cellSize(), parts[3].size], value, { bend: 0.06 }));
    pieces(b).slice(0, 1).concat([pieces(b)[2]]).forEach((values, k) => values.forEach((value, i) => tile(parts[k * 2].at(i), parts[0].size, value, { alpha: shown })));
  }
  // [part of the file it fills, its key, the parts it protects]
  const SEALS = [[1, "H", [0]], [5, "M", [0, 1, 2, 3, 4]], [6, "V", [0, 1, 2, 3, 4, 5]]];
  const drawSeal = (n) => (u, b) => {
    if (!ready(b)) return pending("El motor aún está sellando el archivo");
    const [slot, name, covered] = SEALS[n], missing = b.inverse ? [] : [[1, 5, 6], [5, 6], [6]][n], [parts, values] = drawStrip(b, missing);
    const centre = [W / 2, narrow ? 330 : 270], tag = values[slot], at = (line) => grid(narrow ? 16 : 32, 35, W / 2, (narrow ? 550 : 425) + line * (narrow ? 190 : 110), tag.length);
    const inputs = covered.map((k) => [values[k], parts[k].at, parts[k].size]);
    if (n === 1) {
      const file = grid(14, narrow ? 12 : 20, narrow ? 105 : 190, centre[1], 56), text = b.context.slice(0, 56);
      row(text, file, narrow ? 11 : 18);
      write("archivo original", narrow ? 105 : 190, centre[1] + (narrow ? 40 : 56), 15, DIM);
      inputs.push([text, file, narrow ? 11 : 18]);
    }
    const leave = b.inverse ? 0 : part(u, 0.86, 1), v = u / (b.inverse ? 0.75 : 0.88);
    hash(v, inputs, centre, KEYS[name], leave > 0 ? [] : [[tag, at(0), 32]], narrow ? 46 : 58);
    if (leave > 0) tag.forEach((value, i) => fly(at(0)(i), parts[slot].at(i), leave, [32, parts[slot].size], value));
    if (!b.inverse) return;
    tag.forEach((value, i) => {
      const t = part(u, 0.55, 0.78), same = u > 0.8 + i * 0.002;
      if (t > 0) fly(parts[slot].at(i), at(1)(i), t, [parts[slot].size, 32], value, { ring: same && GOOD });
      if (same) tile(at(0)(i), 32, value, { ring: GOOD });
    });
    if (u > 0.5) write("calculado", W / 2, at(0)(0)[1] - 30, 16, DIM);
    if (u > 0.7) write("guardado en el archivo", W / 2, at(1)(0)[1] - 30, 16, DIM);
    if (u > 0.95) write("Son iguales", W / 2, at(1)(tag.length - 1)[1] + 42, 24, GOOD);
  };
  function drawPlace(u, b) {
    if (!ready(b)) return pending("El motor aún está sellando el archivo");
    const [parts] = drawStrip(b), [side, cell] = own(b), from = parts[side ? 3 : 4].at(cell), at = zoom(0), t = part(u, 0.15, 0.6);
    g.strokeStyle = KEYS.W;
    g.lineWidth = 3;
    g.strokeRect(from[0] - 7, from[1] - 7, 14, 14);
    b.mix[7].forEach((value, i) => fly(from, at(i), t, [5, 33], value));
    for (const way of [-1, 1]) stroke([[from[0] + way * 7, from[1] + 7], [W / 2 + way * (narrow ? 288 : 576), at(0)[1] - 22]], KEYS.W, 2, 0.5 * t);
    if (t === 1) write(`byte ${b.places[0].toLocaleString("es")} del archivo .ampc`, W / 2, at(31)[1] + 56, narrow ? 24 : 30, KEYS.W);
  }

  const gathering = [10, "El bloque se une a los demás. Cada cuadro es un byte real del archivo, tomado a intervalos iguales. El recuadro amarillo marca dónde está tu bloque.", drawGathering];
  const feistel = (text) => Array.from({ length: 7 }, (_, k) => [k < 2 ? 14 : 8, (b) => text(b.inverse ? 7 - k : k + 1), drawFeistel(k)]);
  const rounds = (text) => Array.from({ length: 11 }, (_, n) => [5.5, (b) => text(b.rounds[n + 1]), drawRound(n + 1)]);
  const say = (text) => (b) => text(named(b.plain[0]), b.positions[0], b);
  const encrypting = [
    { name: "Lectura", stage: 0, steps: [
      [6, "Este es el contenido de tu archivo. Las casillas huecas son datos internos de AMPC.", span(drawFile, 0, 0.33)],
      [5, "Cada carácter es un byte, escrito aquí en hexadecimal. AMPC elige 28.", span(drawFile, 0.33, 0.54)],
      [5, (b) => `Los 28 bytes ${b.manifest ? "del manifiesto" : "de tu archivo"} suben a la fila de trabajo. Desde aquí los seguimos hasta el final.`, span(drawFile, 0.54, 1)],
    ] },
    { ...seeds, stage: 1 },
    { name: "Alfabeto", stage: 1, steps: [
      [9, say((value) => `El tablero contiene los 256 bytes posibles, en orden. El primer byte, ${value}, baja a su casilla.`), drawEntering],
      [7, "Empieza la permutación. Los dos dígitos de cada byte se intercambian y el tablero se refleja en su diagonal.", drawMixing(0, 0.5)],
      [12, "Después, cada columna se reordena. El nuevo dígito sale de combinar sus bits con los del otro dígito y con la clave.", drawMixing(0.5, 1)],
      [14, "El mismo movimiento se repite hasta doce veces. La línea blanca es el camino de tu byte.", drawMixing(1, 12)],
      [9, say((value, { index }) => `El alfabeto ya está permutado y ${value} ha quedado en la casilla ${index}. Ese número es x.`), drawFound],
      [9, say((value, { index, shift, digit }) => `La clave marca otra casilla, p = ${shift}. AMPC suma las dos distancias: ${index} + ${shift} = ${digit}.`), drawShift],
      [4, "La suma ocupa el lugar del byte original.", drawLeaving],
      ...nextAlphabets((n, { index, shift, digit }) => `Posición ${n}: el tablero se reordena en otro alfabeto. ${index} + ${shift} = ${digit}.`),
    ] },
    { name: "Entero D", stage: 2, steps: [
      ...Array.from({ length: 28 }, (_, k) => [k < 3 ? 10 : 1.4, (b) => `${k ? `La suma ${k + 1} se multiplica por 511${power(k)} y se añade a D.` : "Las 28 sumas se van a juntar en un solo número, D. La primera entra tal cual."}`, drawPacking(k)]),
      [4, "D ya contiene los 28 bytes: es un número de 32 bytes.", moveD],
    ] },
    { name: "Matriz", stage: 3, steps: [
      [9, "La semilla se despliega en tres números de 32 bytes: a, b y c. El cuarto hueco de la matriz, d, está por calcular.", drawMatrix(0)],
      [14, "Se multiplica la diagonal b × c. Cada fila es b por un byte de c; al caer, las filas se suman.", drawMatrix(1)],
      [11, "Al resultado se le suma D, columna a columna y con sus acarreos.", drawMatrix(2)],
      [10, "Hace falta dividir entre a. Para eso existe a⁻¹, el único número que multiplicado por a da 1.", drawMatrix(3)],
      [12, "Se multiplica por a⁻¹ y el resultado es d, que entra en su hueco de la matriz.", drawMatrix(4)],
      [10, "Comprobación: se multiplica la otra diagonal, a × d.", drawMatrix(5)],
      [11, "La resta de las dos diagonales es el determinante, y es exactamente D. La matriz guarda tus datos.", drawMatrix(6)],
      [4, "Como a, b y c se pueden volver a calcular con la clave, solo hace falta conservar d.", drawMatrix(7)],
    ] },
    { name: "12 rondas", stage: 4, steps: [
      [8, "Los 32 bytes de d forman una rueda. De la semilla sale una máscara para cada uno.", drawWheelStart],
      [17, "El primer byte se suma con su vecino, su máscara, su posición y la ronda. La suma cruza el tablero S y vuelve convertida en otro byte.", drawOne(0, 0)],
      [13, "El segundo byte usa como vecino el que acaba de cambiar. Así cada byte arrastra a los siguientes.", drawOne(0, 1)],
      [12, "La vuelta continúa hasta el byte 32.", (u, b) => drawPass(0, 0, 2, u, b)],
      [12, "La segunda vuelta va en sentido contrario, con máscaras nuevas.", (u, b) => drawPass(0, 1, 0, u, b)],
      [7, (b) => `Al acabar la ronda, la fila completa gira ${b.rounds[0].turn} posiciones.`, (u, b) => drawTurn(0, u, b)],
      ...rounds(({ round, turn }) => `Ronda ${round + 1}: una vuelta en cada sentido y un giro de ${turn}.`),
      [4, "El bloque está cifrado. Vuelve a la fila de trabajo.", drawWheelEnd],
    ] },
    { name: "Mezcla Feistel", stage: 5, steps: [
      gathering,
      ...feistel((n) => (n === 1 ? "Ronda 1 de 7: toda la mitad 2 entra en HMAC y sale convertida en una máscara. La máscara cambia la mitad 1, byte a byte." : `Ronda ${n} de 7: ahora la mitad ${n % 2 ? 2 : 1} decide cómo cambia la mitad ${n % 2 ? 1 : 2}.`)),
    ] },
    { name: "Archivo .ampc", stage: 6, steps: [
      [8, "Las dos mitades se escriben en orden inverso, detrás de la cabecera.", drawJoin],
      [9, "La cabecera entra en HMAC con la clave H y sale su sello.", drawSeal(0)],
      [10, "El archivo original y todo lo escrito hasta ahora dan el sello del contenido.", drawSeal(1)],
      [10, "El último sello cubre todo lo anterior. Cambiar un solo byte lo rompería.", drawSeal(2)],
      [9, "Aquí han terminado los 28 bytes que seguíamos.", drawPlace],
    ] },
  ];
  const decrypting = [
    { name: "Archivo .ampc", stage: 0, steps: [
      [10, "AMPC vuelve a calcular el sello de la cabecera y lo compara con el guardado.", drawSeal(0)],
      [11, "Hace lo mismo con el archivo entero antes de descifrar nada.", drawSeal(2)],
      [8, "Seguiremos estos 32 bytes hasta recuperar el contenido original.", drawPlace],
      [8, "Las dos mitades vuelven a su orden.", back(drawJoin)],
    ] },
    { name: "Mezcla Feistel", stage: 1, steps: [
      ...feistel((n) => (n === 7 ? "Se deshace la ronda 7: la mitad 2 produce la misma máscara que al cifrar. Aplicarla otra vez recupera los bytes anteriores." : `Se deshace la ronda ${n}: la mitad ${n % 2 ? 2 : 1} recupera a la mitad ${n % 2 ? 1 : 2}.`)),
      [8, "La mezcla está deshecha. El bloque se separa de los demás.", back(drawGathering)],
    ] },
    { ...seeds, stage: 2 },
    { name: "12 rondas", stage: 2, steps: [
      [8, "Los 32 bytes forman una rueda. AMPC recorre las rondas al revés, empezando por la 12.", drawWheelStart],
      [7, (b) => `Primero deshace el giro de ${b.rounds[0].turn} posiciones.`, (u, b) => drawTurn(0, u, b)],
      [17, "El byte cruza el tablero S en sentido contrario. Después se le quita la ronda, la posición, la máscara y el vecino.", drawOne(1, 0)],
      [12, "La vuelta continúa con los demás bytes.", (u, b) => drawPass(0, 1, 1, u, b)],
      [12, "La otra vuelta se deshace igual.", (u, b) => drawPass(0, 0, 0, u, b)],
      ...rounds(({ round, turn }) => `Ronda ${round + 1}: deshace el giro de ${turn} y las dos vueltas.`),
      [4, "Han vuelto los 32 bytes de d.", drawWheelEnd],
    ] },
    { name: "Matriz", stage: 3, steps: [
      [10, "d entra en la matriz. La semilla vuelve a producir a, b y c.", drawMatrix(0)],
      [14, "Se multiplica la diagonal a × d. Cada fila es a por un byte de d; al caer, las filas se suman.", drawMatrix(1)],
      [11, "Se multiplica la otra diagonal, b × c.", drawMatrix(2)],
      [11, "La resta de las dos es el determinante: el número D.", drawMatrix(3)],
    ] },
    { name: "Entero D", stage: 4, steps: [
      [4, "D contiene las 28 sumas. Para separarlas se divide entre 511 una y otra vez.", back(moveD)],
      ...Array.from({ length: 28 }, (_, k) => [k < 1 ? 20 : k < 3 ? 9 : 1.4, `${k ? `División ${k + 1}: el resto es la suma ${k + 1}.` : "El resto avanza de byte en byte, como en una división a mano. Lo que queda al final es la primera suma."}`, drawDivision(k)]),
    ] },
    { name: "Alfabeto", stage: 5, steps: [
      [4, "La primera suma baja de la fila de trabajo.", back(drawLeaving)],
      [9, say((value, { index, shift, digit }) => `La clave marca la casilla p = ${shift}. Al quitarla queda x: ${digit} − ${shift} = ${index}.`), back(drawShift)],
      [8, say((value, { index }) => `En la casilla ${index} del alfabeto permutado está el byte original.`), back(drawFound)],
      [16, "La permutación se deshace paso a paso y el tablero vuelve a ordenarse.", back(drawMixing(1, 12))],
      [9, "El último reordenamiento de columnas se deshace con los mismos bits.", back(drawMixing(0.5, 1))],
      [6, "Los dos dígitos vuelven a su sitio.", back(drawMixing(0, 0.5))],
      [8, say((value) => `El byte recuperado es ${value}.`), back(drawEntering)],
      ...nextAlphabets((n, { index, shift, digit }) => `Posición ${n}: ${digit} − ${shift} = ${index}, y en esa casilla está el byte.`),
    ] },
    { name: "Recuperado", stage: 6, steps: [
      [7, (b) => `Los 28 bytes vuelven a su sitio ${b.manifest ? "en el manifiesto" : "en tu archivo"}.`, span(drawFile, 1, 0.54)],
      [8, "Este es el contenido original.", span(drawFile, 0.5, 0.3)],
    ] },
    { name: "Comprobación", stage: 6, steps: [
      [11, "El último sello une el archivo recuperado con el .ampc. Si coincide, todo es correcto.", drawSeal(1)],
    ] },
  ];

  /* Algebra of one block as groups of consecutive operations. After `k` operations of its
     group, each row reads `text(k)`; `say(k)` writes out operation number `k`. */
  function ledger(b) {
    const { inverse } = b, p = b.positions, [a, , , d] = b.matrix;
    const list = (key) => (k) => p.slice(0, k).map((item) => String(key === "m" ? hex(b.plain[p.indexOf(item)]) : item[key]).padStart(3)).join(" ");
    const given = (...rows) => ({ count: 0, rows: rows.map(([name, values]) => [name, () => line(values)]) });
    const symbols = {
      count: 28,
      rows: inverse ? [["x = v − p", list("index")], ["m = π(x)", list("m")]] : [["x = π⁻¹(m)", list("index")], ["p", list("shift")], ["v = x + p", list("digit")]],
      say: (k) => { const item = p[k], n = sub(k + 1); return inverse ? `m${n} = π${n}(${item.digit} − ${item.shift}) = π${n}(${item.index}) = ${hex(b.plain[k])}` : `v${n} = π${n}⁻¹(${hex(b.plain[k])}) + p${n} = ${item.index} + ${item.shift} = ${item.digit}`; },
    };
    const packing = {
      count: 28,
      rows: inverse ? [["v = D mod 511", list("digit")]] : [["D = Σ v·511ⁱ", (k) => (k ? line(b.packing[k - 1]) : "")]],
      say: (k) => (inverse ? `v${sub(k + 1)} = D mod 511 = ${p[k].digit}     D = ⌊D ÷ 511⌋` : `D = D + ${p[k].digit} × 511${power(k)}`),
    };
    const solving = (inverse ? ["a·d", "b·c", "D = a·d − b·c"] : ["b·c", "D + b·c", "a⁻¹", "d = (D+b·c)·a⁻¹"]).map((name, n) => [name, (k) => (k > n ? line(b.steps[n]) : "")]);
    const matrix = { count: solving.length, rows: solving, say: (k) => `${solving[k][0]}   (módulo 2²⁵⁶)` };
    const rounds = b.rounds.map((round) => {
      const passes = inverse ? [2, 1, 0] : [0, 1, 2], sizes = passes.map((pass) => (pass === 2 ? 1 : 32));
      const locate = (k) => { let n = 0; while (n < 2 && k >= sizes[n]) k -= sizes[n++]; return [passes[n], k]; };
      return {
        count: 65,
        rows: [[`s · ronda ${round.round + 1}`, (k) => {
          if (!k) return "";
          const [pass, done] = locate(k - 1), from = round.states[inverse ? pass + 1 : pass], to = round.states[inverse ? pass : pass + 1];
          return line(pass === 2 ? to : from.map((value, i) => ((pass ? 31 - i : i) <= done ? to[i] : value)));
        }]],
        say: (k) => {
          const [pass, done] = locate(k);
          if (pass === 2) return `s = s girado ${round.turn} posiciones`;
          const op = operation(round, pass, done), terms = [op.neighbour, op.mask, op.done, op.round].map(hex), name = `s${sub(op.i)}`;
          return inverse ? `${name} = S⁻¹(${hex(op.output)}) − ${terms.join(" − ")} = ${hex(op.input)}`
            : `${name} = S(${[hex(op.input), ...terms].join(" + ")}) = S(${hex(op.mixed)}) = ${hex(op.output)}`;
        },
      };
    });
    const feistel = b.mix.slice(1).map((after, r) => {
      const [from, to] = inverse ? [after, b.mix[r]] : [b.mix[r], after], list = [...to.keys()].filter(changes(b, r));
      return {
        count: list.length || 1,
        rows: [[`Feistel ${r + 1}`, (k) => (k ? line(from.map((value, i) => (list.indexOf(i) < k ? to[i] : value))) : "")]],
        say: (k) => (list.length ? `y${sub(list[k])} = ${hex(from[list[k]])} ⊕ ${hex(from[list[k]] ^ to[list[k]])} = ${hex(to[list[k]])}` : `Ronda ${r + 1}: el bloque entra en HMAC sin cambiar`),
      };
    });
    const secrets = given(...["cadena", "dominio", "semilla matriz", "semilla rondas"].map((name, n) => [name, b.seeds[n]]));
    const entries = given(["a", a], ["b", b.matrix[1]], ["c", b.matrix[2]], ...(inverse ? [["d", d]] : []));
    return inverse
      ? [given(["y (tu .ampc)", b.mix.at(-1)]), ...feistel.reverse(), secrets, ...rounds, entries, matrix, packing, symbols]
      : [given(["m (tu archivo)", b.plain]), secrets, symbols, packing, entries, matrix, ...rounds, ...feistel];
  }
  function drawAlgebra(fraction, b) {
    const total = b.ledger.reduce((sum, group) => sum + group.count, 0), reached = Math.round(fraction * total);
    const left = narrow ? 8 : 24, start = narrow ? 120 : 190, rows = [];
    let before = 0, said = "";
    for (const group of b.ledger) {
      const k = Math.min(group.count, Math.max(0, reached - before)), active = k > 0 && k < group.count;
      if (k > 0 && reached - before <= group.count) said = group.say(k - 1);
      for (const [name, text] of group.rows) {
        const values = group.count && !k ? "" : text(k), value = narrow ? values : values.replace(/^[0-9A-F]+$/, (all) => all.match(/../g).join(" "));
        // Lists of 28 decimal numbers need two lines on a narrow screen.
        const pieces = narrow && group.count === 28 && group.rows.length + value.length > 66 ? [value.slice(0, 55), value.slice(56)] : [value];
        pieces.forEach((piece, n) => rows.push([n ? "" : name, piece, active]));
      }
      before += group.count;
    }
    const pitch = Math.min(narrow ? 25 : 20.5, (H - 64) / rows.length), size = narrow ? 12 : Math.min(15, pitch * 0.88);
    rows.forEach(([name, value, active], n) => {
      const y = 12 + n * pitch;
      write(narrow ? name.slice(0, 15) : name, left, y, narrow ? 12 : size, active ? ACCENT : DIM, "left");
      write(value, start, y, size, active ? "#fff" : INK, "left", true);
    });
    write(said, W / 2, H - 36, narrow ? 17 : 24, ACCENT, "center", true);
    write(`Operación ${reached} de ${total}`, W / 2, H - 10, narrow ? 14 : 15, DIM);
  }

  // Data
  const available = () => job.trace_available
    ? job.trace.records.reduce((sum, record) => sum + record[1], 0)
    : 0;
  const finished = () => ["completed", "failed", "cancelled"].includes(job.status);
  // The second block is the first one made only of file bytes.
  const featured = () => (job.trace.records[0]?.[0] > 1 ? 2 : 1);
  const setText = (id, text) => { if ($(id).textContent !== text) $(id).textContent = text; };
  function locate(number) {
    let block = number - 1, record = 0;
    while (block >= job.trace.records[record][1]) block -= job.trace.records[record++][1];
    return [record, block];
  }
  function decode(raw) {
    const block = { ...raw };
    for (const key of ["plain", "context", "determinant", "stored", "previous", "link", "prefix"]) block[key] = bytes(raw[key]);
    for (const key of ["packing", "matrix", "steps", "mix", "seeds", "picture"]) block[key] = raw[key].map(bytes);
    block.positions = raw.positions.map((item) => {
      const alphabet = bytes(item.alphabet), cells = new Uint8Array(256);
      alphabet.forEach((value, cell) => { cells[value] = cell; });
      return { ...item, alphabet, cells };
    });
    // Only the first alphabet shows its twelve steps, for every byte of the board.
    block.positions[0].paths = Array.from({ length: 256 }, (_, value) => substitute(value, raw.positions[0].keys, true));
    block.rounds = raw.rounds.map((item) => ({ ...item, states: item.states.map(bytes) }));
    block.seals = raw.seals.map(([offset, tag]) => [offset, bytes(tag)]);
    block.record_end = raw.source_offset - raw.block * 28 + 16 + raw.length;
    // What is calculated here must give the same results as the engine.
    const [a, b, c, d] = block.matrix.map(big);
    const correct = BigInt.asUintN(256, a * d - b * c) === big(block.determinant)
      && block.positions.every((item, i) => outcome(substitute(block.plain[i], item.keys, true)) === item.index)
      && block.positions[0].paths.every((path, value) => outcome(path) === block.positions[0].cells[value])
      && block.rounds.every((round) => round.passes.every((info, pass) => info.mixed.every((value, i) => outcome(substitute(value, info.keys[i], false)) === round.states[pass + 1][i])));
    if (!correct) throw new Error("La animación no coincide con el motor.");
    const [A, B, C, D] = block.matrix, [first, second, third] = block.steps;
    block.numbers = { a: A, b: B, c: C, d: D, D: block.determinant, one: toBytes(1n), ad: toBytes(a * d), bc: raw.inverse ? second : first, sum: second, inv: third };
    block.products = block.packing.map((value, k) => toBytes(big(value) - (k ? big(block.packing[k - 1]) : 0n)));
    block.rows = {};
    block.ledger = ledger(block);
    return block;
  }
  async function load(number) {
    const mine = ++ticket, id = job.id;
    loading = true;
    fetched = performance.now();
    try {
      if (!number) {
        index = 0;
        loading = false;
        show(Object.fromEntries(["salt", "nonce", "diversifier"].map((key) => [key, bytes(job.trace[key])])), opening);
        return;
      }
      const [record, block] = locate(number);
      const raw = await request(`/api/jobs/${id}/blocks/${record}/${block}`);
      if (mine !== ticket || job?.id !== id) return;
      const same = index === number, next = decode(raw);
      index = number;
      loading = false;
      if (live) data = next;
      else show(next, next.inverse ? decrypting : encrypting, same ? time : 0);
      labelBlock();
      // While this block was on its way, the job may have advanced or the slider may have moved.
      if (live && !playing && moment()[0] !== index) load(moment()[0]);
      else refresh();
    } catch (error) {
      if (mine !== ticket) return;
      loading = playing = false;
      labelBlock();
      render();
      setText("film-caption", error.message);
    } finally {
      if (mine === ticket) loading = false;
    }
  }

  /* The whole-file rounds and the seals come long after the block itself. */
  function refresh() {
    if (index && !loading && data.mix && (data.mix.length <= job.trace.mixed || (job.status === "completed" && !data.seals.length))) load(index);
  }

  // Film
  const length = () => { const end = steps.at(-1); return end ? end.start + end.seconds : 0; };
  const current = () => Math.max(0, steps.findLastIndex((step) => step.start <= time));
  function show(block, list, at = 0) {
    const changed = scenes !== list;
    // New data of the same block must not interrupt the step that is playing.
    if (changed || time !== at) stopAt = Infinity;
    data = block;
    scenes = list;
    time = at;
    if (changed) {
      let start = 0;
      steps = list.flatMap((item, scene) => item.steps.map(([seconds, text, draw], i) => {
        start += seconds;
        return { scene, i, start: start - seconds, seconds, text, draw };
      }));
      $("film-chapters").replaceChildren(...list.map(({ name }, n) => {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = name;
        button.addEventListener("click", () => seek(steps.find((step) => step.scene === n).start));
        return button;
      }));
    }
    labelBlock();
    render();
  }
  function seek(value) {
    if (live) clock = value;
    else {
      time = value;
      stopAt = Infinity;
    }
    render();
  }
  /* Plays one operation and stops when it is complete. */
  function go(delta) {
    const here = current(), complete = time >= steps[here].start + steps[here].seconds - 0.02;
    // A step paused halfway is finished first.
    const next = Math.max(0, delta < 0 ? here - 1 : here + Number(complete || playing));
    if (next === steps.length) {
      time = length();
      stopAt = Infinity;
    } else {
      if (next !== here || delta < 0) time = steps[next].start;
      stopAt = steps[next].start + steps[next].seconds - 0.01;
    }
    play(true);
  }

  // Live: `clock` counts the seconds the engine spent transforming blocks.
  const engineSeconds = () => job.trace.times.at(-1)?.[1] ?? 0;
  function moment() {
    const { records, times } = job.trace;
    let first = 0, n = 0;
    while (records[n + 1]?.[1] && clock >= times[n][1]) first += records[n++][1];
    const [start, end] = times[n], done = records[n][1];
    const at = clamp((clock - start) / Math.max(end - start, 1e-9)) * done, block = Math.min(done - 1, Math.floor(at));
    return [first + block + 1, at - block, (end - start) / done];
  }
  function startOf(number) {
    const [record, block] = locate(number), [start, end] = job.trace.times[record];
    return start + ((end - start) * block) / job.trace.records[record][1] + 1e-9;
  }
  function labelPace() {
    setText("film-speed", live
      ? pace ? `${PACES[pace].toLocaleString("es")} veces más lento` : "Ritmo real del motor"
      : `Velocidad ${SPEEDS[speed].toLocaleString("es")}×`);
  }
  function chooseView(on) {
    live = on;
    for (const id of ["film-chapters", "film-prev", "film-next", "film-step"]) $(id).hidden = on;
    setText("film-live", on ? "Ver paso a paso" : "Ver en tiempo real");
    labelPace();
  }
  /* Starts again from the first block, slowly enough to last at least a second. */
  function replay() {
    clock = 0;
    const visible = PACES.findIndex((factor, n) => n >= pace && engineSeconds() * factor >= 1);
    pace = visible < 0 ? PACES.length - 1 : visible;
    labelPace();
  }
  function setLive(on) {
    if (on) {
      film = { data, index, playing };
      pace = 0;
      // Follow the engine while it works.
      if (finished()) replay();
      else clock = engineSeconds();
      chooseView(true);
      load(moment()[0]);
      play(true);
      return;
    }
    // Back to the same moment of the film. A block still on its way belongs to the live view.
    ticket++;
    loading = false;
    ({ data, index } = film);
    chooseView(false);
    labelBlock();
    play(film.playing);
    refresh();
  }

  // Both views
  function labelBlock() {
    const total = available(), slider = $("film-block");
    slider.max = String(total);
    slider.disabled = !total;
    // While it is being dragged, the label names the block that will be loaded.
    const chosen = held === slider ? Number(slider.value) : index;
    if (held !== slider && !loading) slider.value = String(index);
    const start = data?.source_offset, where = !job.trace_available
      ? "Bloques disponibles al verificar el archivo completo"
      : !chosen ? "Inicio" : `Bloque ${chosen.toLocaleString("es")} de ${total.toLocaleString("es")}`;
    const end = data?.manifest ? 0 : Math.min(start + 28, data?.record_end);
    setText("film-block-output", where + (chosen !== index ? "" : index && data?.manifest ? " · manifiesto final" : index && end > 0 ? ` · bytes ${Math.max(0, start).toLocaleString("es")} a ${(end - 1).toLocaleString("es")} del archivo` : ""));
    slider.setAttribute("aria-valuetext", where);
  }
  function render() {
    if (!data || panel.hidden || !canvas.clientWidth) return;
    const ratio = devicePixelRatio || 1, width = canvas.clientWidth, height = canvas.clientHeight;
    const pixels = [Math.round(width * ratio), Math.round(height * ratio)];
    if (canvas.width !== pixels[0] || canvas.height !== pixels[1]) [canvas.width, canvas.height] = pixels;
    narrow = height > width;
    [W, H] = narrow ? [600, 1000] : [1200, 700];
    const scale = Math.min(width / W, height / H) * ratio;
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.clearRect(0, 0, canvas.width, canvas.height);
    g.setTransform(scale, 0, 0, scale, (canvas.width - W * scale) / 2, (canvas.height - H * scale) / 2);
    g.textBaseline = "middle";
    setText("film-play", playing ? "Pausar" : "Reproducir");
    if (live) {
      if (!data.ledger) return;
      const [number, fraction, seconds] = moment();
      // Faster than half a second per block, only complete blocks can be read.
      drawAlgebra(number !== index || seconds * PACES[pace] < 0.5 ? 1 : fraction, data);
      setText("film-scene", "Álgebra en tiempo real");
      setText("film-caption", `El motor dedica ${(seconds * 1000).toLocaleString("es", { maximumFractionDigits: 2 })} ms al cálculo AMPC de cada bloque. ${seconds * PACES[pace] < 0.12 ? "La pantalla muestra los que da tiempo a dibujar." : "Aquí se ven todos, más despacio."}`);
      $("film-time").value = String((1000 * clock) / (engineSeconds() || 1));
      $("film-time").setAttribute("aria-valuetext", `Bloque ${number}`);
      return;
    }
    const step = steps[current()], scene = scenes[step.scene], count = scene.steps.length;
    // Each step ends a little early and holds still, so that its result can be read.
    step.draw(clamp((time - step.start) / step.seconds / 0.9), data);
    if (index) drawTrail(data, scene.stage);
    setText("film-scene", scene.name);
    setText("film-caption", typeof step.text === "string" ? step.text : step.text(data));
    setText("film-step", `Paso ${step.i + 1} de ${count}`);
    [...$("film-chapters").children].forEach((button, k) => button.setAttribute("aria-current", String(k === step.scene)));
    $("film-time").value = String((1000 * time) / length());
    $("film-time").setAttribute("aria-valuetext", `${scene.name}, paso ${step.i + 1} de ${count}`);
  }
  function frame(now) {
    if (!playing || !job) { looping = false; return; }
    // The picture waits while the time slider is held.
    const waiting = held === $("film-time"), elapsed = waiting ? 0 : Math.min(100, now - last) / 1000;
    last = now;
    if (live) {
      clock = Math.min(engineSeconds(), clock + elapsed / PACES[pace]);
      const [number] = moment();
      if (clock >= engineSeconds() && finished() && number === index && !waiting) playing = false;
      // Each request costs the engine some time, so there are at most eight per second.
      if (number !== index && !loading && now - fetched > 120) load(number);
    } else {
      time = Math.min(length(), stopAt, time + elapsed * SPEEDS[speed]);
      if (time >= stopAt) {
        playing = false;
        stopAt = Infinity;
      } else if (time >= length() && !waiting) {
        // After the keys comes one block, and the film ends with it.
        if (index) playing = false;
        else if (!loading && available() >= featured()) load(featured());
        else if (finished() && !loading) playing = false;
      }
    }
    // Asked for first, so that an error while drawing cannot stop the animation for good.
    requestAnimationFrame(frame);
    render();
  }
  function play(on) {
    playing = on;
    if (on && !looping) {
      looping = true;
      last = performance.now();
      requestAnimationFrame(frame);
    }
    render();
  }

  $("film-play").addEventListener("click", () => {
    if (!playing && live && finished() && clock >= engineSeconds()) replay();
    if (!playing && !live && index && time >= length()) time = 0;
    stopAt = Infinity;
    play(!playing);
  });
  $("film-prev").addEventListener("click", () => go(-1));
  $("film-next").addEventListener("click", () => go(1));
  $("film-live").addEventListener("click", () => setLive(!live));
  $("film-speed").addEventListener("click", () => {
    if (live) pace = (pace + 1) % PACES.length;
    else speed = (speed + 1) % SPEEDS.length;
    labelPace();
    render();
  });
  $("film-time").addEventListener("input", (event) => {
    seek((event.target.value / 1000) * (live ? engineSeconds() : length()));
    if (live && !loading) load(moment()[0]);
  });
  for (const id of ["film-time", "film-block"]) $(id).addEventListener("pointerdown", () => { held = $(id); });
  for (const name of ["pointerup", "pointercancel"]) addEventListener(name, () => { held = null; });
  $("film-block").addEventListener("input", () => { if (held) labelBlock(); });
  $("film-block").addEventListener("change", (event) => {
    const number = Number(event.target.value);
    if (live && number) clock = startOf(number);
    if (!live || number) load(number);
    else labelBlock();
  });
  $("film-full").addEventListener("click", () => (document.fullscreenElement ? document.exitFullscreen() : panel.requestFullscreen()));
  document.addEventListener("fullscreenchange", () => {
    $("film-full").textContent = document.fullscreenElement ? "Salir de pantalla completa" : "Pantalla completa";
  });
  $("film-full").hidden = !document.fullscreenEnabled;
  new ResizeObserver(render).observe(canvas);

  function update(next, fetchJson) {
    if (!next?.trace) {
      // The canvas and the decoded block hold file contents: drop both.
      ticket++;
      job = data = film = null;
      scenes = steps = [];
      playing = loading = false;
      chooseView(false);
      canvas.width = canvas.height = 0;
      if (document.fullscreenElement === panel) document.exitFullscreen();
      panel.hidden = true;
      return;
    }
    const fresh = job?.id !== next.id;
    job = next;
    request = fetchJson;
    panel.hidden = false;
    const over = finished(), record = job.trace.records.at(-1);
    const status = over ? "El motor ha terminado" : job.status === "cancelling" ? "Cancelando la operación" : phases[job.phase] ?? phases.upload;
    const counting = !over && record && ["transform", "inverse"].includes(job.phase) && record[1] < record[0];
    const mixing = !over && ["mix", "unmix"].includes(job.phase);
    setText("flow-live", status + (counting ? ` · registro ${job.phase_record}, bloque ${record[1].toLocaleString("es")} de ${record[0].toLocaleString("es")}` : mixing ? ` · ronda ${job.phase_record} de 7` : ""));
    $("film-live").disabled = !available();
    if (fresh) {
      chooseView(false);
      load(0);
      // The film is the content itself and has a pause button, so it plays even when
      // the system asks for reduced motion. Only the scrolling respects that setting.
      play(true);
      if (!over) panel.scrollIntoView({ block: "start", behavior: motion.matches ? "auto" : "smooth" });
    } else {
      labelBlock();
      refresh();
    }
  }

  window.AMPCFlow = { update };
})();
