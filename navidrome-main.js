/* Soranix: Navidrome (and other Subsonic / OpenSubsonic servers), the background part.
   Your own music server, asked through its Subsonic API (https://www.subsonic.org/pages/api.jsp,
   https://opensubsonic.netlify.app). Answers come back in the same shapes as from SoundCloud
   (see SC_FN in main.js), so the player treats every web service alike.
   Login: the Subsonic token way. Your password is used once, to make the token
   (md5(password + salt)); only the server address, user name, salt and token are kept, in
   navidrome.json in Soranix's settings folder (encrypted with the system keyring where there is
   one). The password itself is never saved. */
const https = require('node:https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { safeStorage } = require('electron');

const API_VERSION = '1.16.1', CLIENT = 'Soranix';
let fileFor = async () => { throw new Error('Navidrome is not connected'); };   // (set by register)

// Use the chosen trust anchor only for this login. Node still checks the host,
// expiration and certificate chain. Do not redirect authenticated requests.
function certificate(bytes) {
  if (!Array.isArray(bytes) || !bytes.length || bytes.length > 65536 ||
      !bytes.every(b => Number.isInteger(b) && b >= 0 && b <= 255))
    throw new Error('Choose one public certificate up to 64 KB.');
  const data = Buffer.from(bytes);
  const text = data.toString('ascii').trim();
  if (text.includes('PRIVATE KEY') || (text.includes('-----BEGIN') &&
      !/^-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----$/.test(text)))
    throw new Error('Choose one public certificate, without a private key.');
  try { return new crypto.X509Certificate(data).toString(); }
  catch { throw new Error('Invalid certificate. Choose a PEM or DER certificate.'); }
}

function postWithCertificate(url, q, ca) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, {
      ca, method: 'POST', signal: AbortSignal.timeout(30000),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' }
    }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('error', reject);
      res.on('end', () => resolve({ status: res.statusCode, json: () => JSON.parse(Buffer.concat(chunks).toString()) }));
    });
    req.on('error', reject);
    req.end(q.toString());
  });
}

let serveMedia;

function register(ipcMain, app, origin) {
  const FILE = path.join(app.getPath('userData'), 'navidrome.json');
  let login = null;   // { base, user, salt, token }

  const canLock = () => { try { return safeStorage.isEncryptionAvailable(); } catch { return false; } };
  function load() {
    if (login) return login;
    try {
      const j = JSON.parse(fs.readFileSync(FILE, 'utf8'));
      const raw = j.locked ? safeStorage.decryptString(Buffer.from(j.data, 'base64')) : j.data;
      login = JSON.parse(raw);
    } catch { login = null; }
    return login;
  }
  function save(l) {
    login = l;
    const raw = JSON.stringify(l), locked = canLock();
    const data = locked ? safeStorage.encryptString(raw).toString('base64') : raw;
    fs.writeFileSync(FILE, JSON.stringify({ locked, data }), { mode: 0o600 });
  }
  function forget() { login = null; try { fs.rmSync(FILE, { force: true }); } catch {} }

  // the server address as typed: http(s) only, no path parts after it (a reverse proxy sub-path stays)
  function cleanBase(url) {
    let s = String(url || '').trim();
    if (!/^https?:\/\//i.test(s)) s = 'http://' + s;
    const u = new URL(s);
    if (!/^https?:$/.test(u.protocol)) throw new Error('the server address must start with http:// or https://');
    return (u.origin + u.pathname).replace(/\/+(app\/?.*)?$/, '').replace(/\/rest$/, '');
  }
  const authQuery = l => new URLSearchParams({ u: l.user, t: l.token, s: l.salt, v: API_VERSION, c: CLIENT });
  // a link to one of the server's files (stream, cover): carries the token, like every Subsonic app
  function remoteLink(l, method, params) {
    const q = authQuery(l);
    for (const [k, v] of Object.entries(params || {})) if (v != null && v !== '') q.set(k, String(v));
    return `${l.base}/rest/${method}?${q}`;
  }
  // Signed local URLs let Chromium play audio and show artwork without changing
  // Electron's certificate policy. Logout or a new login invalidates old links.
  function signature(l, payload) {
    return crypto.createHmac('sha256', l.mediaKey).update(payload).digest('hex');
  }
  function link(l, method, params) {
    if (!l.ca) return remoteLink(l, method, params);
    const payload = Buffer.from(JSON.stringify([method, params])).toString('base64url');
    return origin + '/nd-media/' + signature(l, payload) + '/' + payload;
  }
  serveMedia = (req, res, rel) => {
    const fail = code => {
      if (res.headersSent) return res.destroy();
      res.writeHead(code); res.end();
    };
    const l = load();
    const [, mac, payload, extra] = rel.split('/');
    if (!l?.ca || !l.mediaKey || !payload || extra !== undefined ||
        !['GET', 'HEAD'].includes(req.method) || req.headers.host !== new URL(origin).host ||
        mac !== signature(l, payload)) return fail(404);
    const [method, params] = JSON.parse(Buffer.from(payload, 'base64url'));
    if (!['getCoverArt', 'stream', 'download'].includes(method)) return fail(404);
    const headers = {};
    if (req.headers.range) headers.Range = req.headers.range;
    const upstream = https.request(remoteLink(l, method, params), { ca: l.ca, method: req.method, headers }, media => {
      media.on('error', () => fail(502));
      if (![200, 206, 416].includes(media.statusCode)) { media.resume(); return fail(502); }
      const out = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; sandbox", 'Cross-Origin-Resource-Policy': 'same-origin' };
      for (const key of ['content-type', 'content-length', 'content-range', 'accept-ranges'])
        if (media.headers[key]) out[key] = media.headers[key];
      res.writeHead(media.statusCode, out);
      media.pipe(res);
    });
    upstream.setTimeout(60000, () => upstream.destroy(new Error('Timeout')));
    upstream.on('error', () => { if (!res.destroyed) fail(502); });
    res.on('close', () => upstream.destroy());
    upstream.end();
  };
  async function call(method, params = {}, l = load()) {
    if (!l) throw new Error('Connect to your Navidrome server first (library).');
    const q = authQuery(l); q.set('f', 'json');
    for (const [k, v] of Object.entries(params)) {
      if (v == null) continue;
      for (const x of Array.isArray(v) ? v : [v]) q.append(k, String(x));
    }
    let r;
    const url = `${l.base}/rest/${method}`;
    try {
      r = l.ca ? await postWithCertificate(url, q, l.ca)
        : await fetch(url, { method: 'POST', body: q, signal: AbortSignal.timeout(30000) });
    } catch (err) {
      const code = err.cause?.code || err.code || '';
      if (/CERT|ISSUER|SELF_SIGNED|VERIFY_LEAF/.test(code))
        throw new Error('HTTPS certificate rejected. Check the server name, expiry and trusted certificate.');
      throw new Error(`Could not reach the server at ${l.base}.`);
    }
    if (r.status === 404) throw new Error('That address has no Subsonic API (is it the Navidrome address?)');
    let j;
    try { j = (await r.json())['subsonic-response']; } catch { throw new Error(`The server answered ${r.status}, not a Subsonic answer.`); }
    if (!j) throw new Error('The server gave no Subsonic answer.');
    if (j.status !== 'ok') {
      const e = j.error || {};
      if (e.code === 40 || e.code === 41) throw new Error('Wrong user name or password.');
      if (e.code === 70) throw new Error('The server could not find this.');
      throw new Error(e.message || 'The server refused this request.');
    }
    return j;
  }

  // ---- what Soranix gets: the same shapes as from SoundCloud / YouTube Music
  const cover = (l, id, size) => (id ? link(l, 'getCoverArt', { id, size }) : '');
  const year = y => (y ? String(y) : '');
  const songCount = n => (n === 1 ? '1 song' : `${n || 0} songs`);
  function song(s, l = load()) {
    if (!s || s.isDir || s.isVideo) return null;
    const artists = Array.isArray(s.artists) && s.artists.length ? s.artists.map(a => a.name).filter(Boolean) : [s.artist || s.displayArtist || ''].filter(Boolean);
    return { kind: 'track', videoId: String(s.id), url: '', type: '', title: s.title || '', artists, album: s.album || '',
      dur: (Number(s.duration) || 0) * 1000, img: cover(l, s.coverArt, 64), imgLarge: cover(l, s.coverArt, 600),
      albumId: s.albumId || '', artistId: s.artistId || '', starred: !!s.starred };
  }
  const songs = (list, l = load()) => (list || []).map(s => song(s, l)).filter(Boolean);
  function album(a, l = load()) {
    if (!a) return null;
    return { type: 'album', id: String(a.id), name: a.name || a.title || '',
      sub: ['Album', a.artist || a.displayArtist || '', year(a.year)].filter(Boolean).join(' • '),
      img: cover(l, a.coverArt, 200), imgLarge: cover(l, a.coverArt, 600) };
  }
  function artist(a, l = load()) {
    if (!a) return null;
    return { type: 'artist', id: String(a.id), name: a.name || '', sub: a.albumCount ? `${a.albumCount} album${a.albumCount === 1 ? '' : 's'}` : '',
      img: cover(l, a.coverArt || a.id, 200), imgLarge: cover(l, a.coverArt || a.id, 600) };
  }
  function playlist(p, l = load()) {
    return { id: String(p.id), name: p.name || '', sub: ['Playlist', p.owner && p.owner !== l.user ? p.owner : '', songCount(p.songCount)].filter(Boolean).join(' • '),
      img: cover(l, p.coverArt, 200), own: !p.owner || p.owner === l.user, sharing: p.public ? 'public' : 'private', description: p.comment || '' };
  }
  const PAGE = 40, HOME_PAGE = 60;
  const ownPlaylist = async id => {
    const p = (await call('getPlaylist', { id })).playlist;
    if (p.owner && p.owner !== load().user) throw new Error('this isn\'t your playlist');
    return p;
  };

  const ND_FN = {
    async signedIn() { return !!load(); },
    // the server address for links to its own web page (Navidrome's /app)
    async base() { return load()?.base || ''; },
    // connect: checked with the server right away; nothing is kept if it says no
    async setLogin(url, user, pass, cert) {
      const base = cleanBase(url), u = String(user || '').trim(), p = String(pass || '');
      if (!u || !p) throw new Error('give the user name and password');
      const salt = crypto.randomBytes(12).toString('hex');
      const l = { base, user: u, salt, token: crypto.createHash('md5').update(p + salt).digest('hex') };
      if (cert != null) {
        if (!base.startsWith('https://')) throw new Error('Use an https:// address with a trusted certificate.');
        l.ca = certificate(cert);
        l.mediaKey = crypto.randomBytes(32).toString('hex');
      }
      const j = await call('ping', {}, l);
      save({ ...l, server: j.type || 'subsonic', serverVersion: j.serverVersion || j.version || '' });
      return { name: u, handle: u + '@' + new URL(base).host, base };
    },
    async logout() { forget(); return true; },
    async account() { const l = load(); return l ? { name: l.user, handle: l.user + '@' + new URL(l.base).host, base: l.base } : null; },
    async ping() { await call('ping'); return true; },

    // search: songs, albums or artists, 40 at a time (next: where the next page starts)
    async findPage(q, filter, next) {
      const off = Number(next) || 0, kind = filter === 'albums' ? 'album' : filter === 'artists' ? 'artist' : 'song';
      const r = (await call('search3', { query: String(q || ''), songCount: kind === 'song' ? PAGE : 0, songOffset: off,
        albumCount: kind === 'album' ? PAGE : 0, albumOffset: off, artistCount: kind === 'artist' ? PAGE : 0, artistOffset: off })).searchResult3 || {};
      const l = load();
      const items = kind === 'album' ? (r.album || []).map(a => album(a, l)) : kind === 'artist' ? (r.artist || []).map(a => artist(a, l)) : songs(r.song, l);
      return { items: items.filter(Boolean), next: items.length >= PAGE ? String(off + PAGE) : null };
    },
    // Discover: the server's album lists, and a handful of random songs
    async home() {
      const l = load();
      const lists = [['newest', 'Recently added'], ['recent', 'Recently played'], ['frequent', 'Most played'], ['starred', 'Starred albums'], ['random', 'Random albums']];
      const shelves = await Promise.all(lists.map(async ([type, title]) => {
        try { return { title, items: ((await call('getAlbumList2', { type, size: HOME_PAGE })).albumList2?.album || []).map(a => album(a, l)).filter(Boolean), more: { id: type, params: null } }; }
        catch { return { title, items: [], more: null }; }
      }));
      try { shelves.splice(1, 0, { title: 'Random songs', items: songs((await call('getRandomSongs', { size: HOME_PAGE })).randomSongs?.song, l), more: { id: 'randomSongs', params: null } }); } catch {}
      return shelves.filter(s => s.items.length);
    },
    // Discover's More: the next part of a section (id: the list's kind the first time, then next
    // says where it goes on). Random lists just give new picks.
    async shelfMore(id, _params, next) {
      const [type, at] = next ? String(next).split(':') : [String(id), String(HOME_PAGE)];
      const off = Number(at) || 0, l = load();
      if (type === 'randomSongs') return { items: songs((await call('getRandomSongs', { size: HOME_PAGE })).randomSongs?.song, l), next: 'randomSongs:0' };
      if (!['newest', 'recent', 'frequent', 'starred', 'random'].includes(type)) throw new Error('unknown section');
      const items = ((await call('getAlbumList2', { type, size: HOME_PAGE, offset: type === 'random' ? 0 : off })).albumList2?.album || []).map(a => album(a, l)).filter(Boolean);
      return { items, next: items.length >= HOME_PAGE ? `${type}:${off + HOME_PAGE}` : null };
    },
    async album(id) {
      const a = (await call('getAlbum', { id })).album || {};
      return songs(a.song);
    },
    // an artist: every song of theirs, album by album, newest album first (up to 40 albums)
    async artist(id) {
      const a = (await call('getArtist', { id })).artist || {};
      const albums = (a.album || []).slice().sort((x, y) => (y.year || 0) - (x.year || 0)).slice(0, 40);
      const out = [];
      for (let i = 0; i < albums.length; i += 6) {
        const part = await Promise.all(albums.slice(i, i + 6).map(x => ND_FN.album(x.id).catch(() => [])));
        out.push(...part.flat());
      }
      // only on other people's albums (compilations, guest spots): their songs, found by name
      if (!out.length && a.name) {
        const hits = songs((await call('search3', { query: a.name, songCount: 300, albumCount: 0, artistCount: 0 })).searchResult3?.song);
        const want = a.name.toLowerCase();
        out.push(...hits.filter(s => s.artistId === String(id) || s.artists.some(n => n.toLowerCase() === want)));
      }
      return out;
    },
    async playlist(id) { return songs((await call('getPlaylist', { id })).playlist?.entry); },
    // Starred songs: Navidrome's favourites (the heart in its web page)
    async liked() { return songs((await call('getStarred2')).starred2?.song); },
    async playlists() {
      const l = load();
      return ((await call('getPlaylists')).playlists?.playlist || []).map(p => playlist(p, l));
    },
    // Starred albums and artists (the library's Starred albums / Starred artists), newest star first
    async starredMore() {
      const r = (await call('getStarred2')).starred2 || {}, l = load();
      const byStar = list => (list || []).slice().sort((x, y) => String(y.starred || '').localeCompare(String(x.starred || '')));
      return { albums: byStar(r.album).map(a => album(a, l)).filter(Boolean), artists: byStar(r.artist).map(a => artist(a, l)).filter(Boolean) };
    },
    // star or unstar a whole album or artist
    async starItem(kind, id, on) {
      const key = { album: 'albumId', artist: 'artistId' }[kind];
      if (!key || !id) throw new Error('only albums and artists');
      await call(on ? 'star' : 'unstar', { [key]: String(id) });
      return true;
    },
    async like(ids) { await call('star', { id: (ids || []).map(String) }); return true; },
    async unlike(ids) { await call('unstar', { id: (ids || []).map(String) }); return true; },
    async newPlaylist(title, ids) {
      const name = String(title || '').trim().slice(0, 200);
      if (!name) throw new Error('give the playlist a name');
      const j = await call('createPlaylist', { name, songId: (ids || []).map(String) });
      // (older servers answer without the playlist: found by its name)
      const p = j.playlist || ((await call('getPlaylists')).playlists?.playlist || []).find(x => x.name === name);
      if (!p) throw new Error('the server did not make the playlist');
      return { ...playlist(p), type: 'playlist' };
    },
    async addToPlaylist(id, ids) {
      const have = new Set(((await ownPlaylist(id)).entry || []).map(s => String(s.id)));
      const add = (ids || []).map(String).filter(x => !have.has(x));
      if (add.length) await call('updatePlaylist', { playlistId: id, songIdToAdd: add });
      return true;
    },
    async editPlaylist(id, change) {
      const p = await ownPlaylist(id), q = { playlistId: id };
      if (change?.title != null) { const t = String(change.title).trim(); if (!t) throw new Error('give the playlist a name'); q.name = t; }
      if (change?.description != null) q.comment = String(change.description);
      if (change?.sharing != null) q.public = change.sharing === 'public';
      await call('updatePlaylist', q);
      return { ...playlist({ ...p, name: q.name ?? p.name, comment: q.comment ?? p.comment, public: q.public ?? p.public }), type: 'playlist' };
    },
    async deletePlaylist(id) { await ownPlaylist(id); await call('deletePlaylist', { id }); return true; },
    // songs out of the playlist: by their places in it (every copy of a song that's picked)
    async removeFromPlaylist(id, ids) {
      const gone = new Set((ids || []).map(String));
      const at = ((await ownPlaylist(id)).entry || []).map((s, i) => (gone.has(String(s.id)) ? i : -1)).filter(i => i >= 0);
      if (at.length) await call('updatePlaylist', { playlistId: id, songIndexToRemove: at });
      return at.length;
    },
    // where: 'up' | 'down' | 'top' | 'bottom' | { before: a song's id, or null for the end }.
    // Subsonic has no "move": the playlist's whole song list is sent again in the new order.
    async moveInPlaylist(id, ids, where) {
      const pick = new Set((ids || []).map(String));
      const now = ((await ownPlaylist(id)).entry || []).map(s => String(s.id));
      let order = now.slice();
      if (where === 'top' || where === 'bottom') {
        const moved = order.filter(n => pick.has(n)), rest = order.filter(n => !pick.has(n));
        order = where === 'top' ? [...moved, ...rest] : [...rest, ...moved];
      } else if (where === 'up') {
        for (let i = 1; i < order.length; i++) if (pick.has(order[i]) && !pick.has(order[i - 1])) [order[i - 1], order[i]] = [order[i], order[i - 1]];
      } else if (where === 'down') {
        for (let i = order.length - 2; i >= 0; i--) if (pick.has(order[i]) && !pick.has(order[i + 1])) [order[i + 1], order[i]] = [order[i], order[i + 1]];
      } else if (where && typeof where === 'object') {
        const moved = order.filter(n => pick.has(n)), rest = order.filter(n => !pick.has(n));
        const b = where.before == null ? -1 : rest.indexOf(String(where.before));
        rest.splice(b < 0 ? rest.length : b, 0, ...moved);
        order = rest;
      } else throw new Error('bad move');
      if (order.join() !== now.join()) await call('createPlaylist', { playlistId: id, songId: order });
      return order;
    },
    // a song to play: its stream link (the original file; the server may convert it if set to)
    async stream(id) {
      const l = load();
      const s = song((await call('getSong', { id })).song, l);
      if (!s) throw new Error('the server could not find this song');
      return { url: link(l, 'stream', { id }), hls: false, track: s };
    },
    // a song's lyrics from the server (embedded in the file, or an .lrc next to it): timed ones
    // first, in the shape LRCLIB answers in (OpenSubsonic songLyrics; older servers: none)
    async lyrics(id) {
      let list;
      try { list = (await call('getLyricsBySongId', { id: String(id) })).lyricsList?.structuredLyrics || []; } catch { return null; }
      const pick = list.find(x => x.synced && x.line?.length) || list.find(x => x.line?.length);
      if (!pick) return null;
      const off = Number(pick.offset) || 0;
      const stamp = ms => { ms = Math.max(0, ms); const m = Math.floor(ms / 60000), s = (ms % 60000) / 1000; return `[${String(m).padStart(2, '0')}:${s.toFixed(2).padStart(5, '0')}]`; };
      const plain = pick.line.map(l => l.value || '').join('\n');
      return { source: 'navidrome', trackName: pick.displayTitle || '', artistName: pick.displayArtist || '', instrumental: false, plainLyrics: plain,
        syncedLyrics: pick.synced ? pick.line.map(l => stamp((Number(l.start) || 0) - off) + (l.value || '')).join('\n') : '' };
    },
    // "now playing" (submission false) and a finished play (true): the server's play counts,
    // Recently played, and its own Last.fm / ListenBrainz forwarding if you set that up there
    async scrobble(id, submission) { await call('scrobble', { id: String(id), submission: !!submission, time: submission ? Date.now() : undefined }); return true; },
  };

  // a song's original file on the server, for Download: its link and file type (flac, mp3...)
  fileFor = async id => {
    const l = load(); if (!l) throw new Error('Connect to your Navidrome server first (library).');
    const s = (await call('getSong', { id: String(id) })).song || {};
    return { url: link(l, 'download', { id: String(id) }), suffix: String(s.suffix || '').toLowerCase(), size: Number(s.size) || 0 };
  };

  ipcMain.handle('ndapi', async (_e, fn, args) => {
    if (!Object.hasOwn(ND_FN, fn)) throw new Error('unknown Navidrome call');
    return ND_FN[fn](...(Array.isArray(args) ? args : []));
  });
}

module.exports = { register, serveMedia(req, res, rel) {
  if (serveMedia) return serveMedia(req, res, rel);
  res.writeHead(404); res.end();
}, fileFor: id => fileFor(id) };
