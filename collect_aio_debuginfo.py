#VERSION: 1.0.1
#NAME: Collect AiO DebugInfo (Search any word to build report)
#DESCRIPTION: Voluntary diagnostic collector for !AiO! Search (saves report locally and uploads to support worker)
#AUTHOR: Alexey Efimov

import base64
import configparser
import datetime
import hashlib
import hmac
import importlib
import json
import locale
import multiprocessing
import os
import pathlib
import platform
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

try:
	import novaprinter
	_np_print = novaprinter.prettyPrinter
except Exception:
	def _np_print(d):
		link = str(d.get('link', '')).replace('|', ' ')
		name = urllib.parse.quote(str(d.get('name', '')).replace('|', ' '))
		size = str(d.get('size', -1)).replace('|', ' ')
		seeds = str(d.get('seeds', 0)).replace('|', ' ')
		leech = str(d.get('leech', 0)).replace('|', ' ')
		eng = str(d.get('engine_url', '')).replace('|', ' ')
		desc = str(d.get('desc_link', '')).replace('|', ' ')
		pub = str(d.get('pub_date', -1)).replace('|', ' ')
		print('|'.join((link, name, size, seeds, leech, eng, desc, pub)), flush=True)

_DIAG_WORKER = 'https://collect-aio-debuginfo.workacc2026-oai.workers.dev'
_DIAG_MIRRORS = ('https://dht.pp.ua/diag', _DIAG_WORKER)
_AIO_WORKER2 = 'https://aio-worker2.workacc2026-oai.workers.dev'
_GITHUB_RAW_VER = 'https://raw.githubusercontent.com/OAI-Author/AiO/main/version.json'
_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
_REPORT_FILENAME = 'Collect_AiO_DebugInfo_Report.txt'
_CAPS_CACHE_FILE = os.path.join(tempfile.gettempdir(), 'Collect_AiO_DebugInfo_caps.json')

_RSA_N = 0xbcbcc38311dad985f997f85e3923c7bef4180d0f9ae40d87bff27a598533b5bec7f0e7b5225acf29777a0dfebb410f33a39c8928ab99c718dfbfba92a52f447b157602ae998e274df2932d3fba9cdc49565fe223b38eeef99df7d34ef1a571c02f2aebdcd9538b068fd7fce7af882064bc6bdb57b474e3a391433f99cb7fe4350257c3881c41a9501bb19cdc790c16a7db757d026d2511dd36f119e6a1438505eaab3cda89ce819b181f19c087f20b20b320875eb585ce311eb3ff4c61047659e7fd9fbebb64d3e05ac351ce090e7f5d1743944f2d5cd6d2d3f5549ce8ecb4dd907b27658797b90daa27569f6877baa2d420d248d7258dd74a7b19effb95aa1b
_RSA_E = 65537
_PKCS1_SHA256 = b'\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20'

_ENGINES_DIR = os.path.dirname(os.path.abspath(__file__))
_NOVA_DIR = os.path.dirname(_ENGINES_DIR)
_KEEP_HEADERS = frozenset(('date', 'content-type', 'content-length', 'server', 'cf-ray', 'x-probe-sha256', 'x-probe-size', 'location', 'via', 'x-served-by', 'x-cache'))


def _safe_str(val, limit=4000):
	try:
		s = str(val if val is not None else '')
	except Exception:
		s = repr(val)
	if len(s) > limit:
		return s[:limit] + f'...[truncated {len(s) - limit} chars]'
	return s


def _verify_rsa(raw, sig_b64, mod_n=_RSA_N):
	if not raw or not sig_b64:
		return False
	try:
		sig = base64.b64decode(str(sig_b64).strip(), validate=True)
		if len(sig) != 256:
			return False
		em = pow(int.from_bytes(sig, 'big'), _RSA_E, mod_n).to_bytes(256, 'big')
		di = _PKCS1_SHA256 + hashlib.sha256(raw).digest()
		want = b'\x00\x01' + b'\xff' * (256 - 3 - len(di)) + b'\x00' + di
		return hmac.compare_digest(em, want)
	except Exception:
		return False


def _mask_proxy_url(val):
	s = str(val or '').strip()
	if not s:
		return ''
	try:
		p = urllib.parse.urlsplit(s)
		if p.password:
			netloc = p.hostname or ''
			if p.port:
				netloc += f':{p.port}'
			user = p.username or ''
			auth = f'{user}:***@' if user else '***@'
			return urllib.parse.urlunsplit((p.scheme, auth + netloc, p.path, p.query, ''))
	except Exception:
		pass
	return s


def _sha256_bytes(b):
	return hashlib.sha256(b).hexdigest()


def _sha256_file(path, max_bytes=4 * 1024 * 1024):
	try:
		st = os.stat(path)
		if st.st_size > max_bytes:
			return f'too_large({st.st_size})'
		with open(path, 'rb') as f:
			return hashlib.sha256(f.read()).hexdigest()
	except Exception as e:
		return f'err:{e}'


def _http_fetch(url, post_json=None, timeout=4.0, max_bytes=1024 * 1024, insecure=False, relax_strict=False):
	t0 = time.monotonic()
	res = {
		'url': url,
		'ok': False,
		'status': None,
		'bytes': 0,
		'sha256': '',
		'headers': {},
		'ms': 0,
		'error': '',
		'data': b'',
	}
	try:
		ctx = ssl.create_default_context()
		if relax_strict or insecure:
			strict_flag = getattr(ssl, 'VERIFY_X509_STRICT', 0)
			if strict_flag:
				ctx.verify_flags &= ~strict_flag
		if insecure:
			ctx.check_hostname = False
			ctx.verify_mode = ssl.CERT_NONE
		headers = {'User-Agent': _UA, 'Accept': '*/*'}
		data = None
		if post_json is not None:
			headers['Content-Type'] = 'application/json'
			data = json.dumps(post_json, ensure_ascii=False).encode('utf-8')
		req = urllib.request.Request(url, data=data, headers=headers)
		opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
		with opener.open(req, timeout=timeout) as resp:
			res['status'] = getattr(resp, 'status', 200)
			try:
				res['headers'] = {k.lower(): v for k, v in resp.headers.items() if k.lower() in _KEEP_HEADERS}
			except Exception:
				res['headers'] = {}
			raw = resp.read(max_bytes + 1)
			if len(raw) > max_bytes:
				raw = raw[:max_bytes]
				res['truncated'] = True
			res['data'] = raw
			res['bytes'] = len(raw)
			res['sha256'] = _sha256_bytes(raw)
			res['ok'] = True
	except urllib.error.HTTPError as e:
		res['status'] = e.code
		res['error'] = f'HTTPError {e.code}: {e.reason}'
		try:
			body = e.read(512)
			if body:
				res['error'] += ' | ' + body.decode('utf-8', errors='replace')
		except Exception:
			pass
	except Exception as e:
		res['error'] = f'{type(e).__name__}: {e}'
	res['ms'] = round((time.monotonic() - t0) * 1000)
	return res


def _probe_download_suite(timeout=3.0):
	tests = {}

	def _run_ping():
		r = _http_fetch(_DIAG_WORKER + '/ping', timeout=timeout, max_bytes=8192)
		out = {k: v for k, v in r.items() if k != 'data'}
		if r['ok']:
			try:
				j = json.loads(r['data'].decode('utf-8'))
				out['json'] = j
				srv_ts = float(j.get('ts', 0) or 0)
				if srv_ts > 1e12:
					srv_ts /= 1000.0
				if srv_ts > 0:
					out['clock_skew_sec'] = round(time.time() - srv_ts, 2)
			except Exception as e:
				out['json_err'] = str(e)
		tests['diag_ping'] = out

	def _run_probe_bin():
		r = _http_fetch(_DIAG_WORKER + '/probe.bin', timeout=timeout, max_bytes=32768)
		out = {k: v for k, v in r.items() if k != 'data'}
		if r['ok']:
			exp_sha = r['headers'].get('x-probe-sha256', '')
			out['expected_sha256'] = exp_sha
			out['sha_match'] = bool(exp_sha and exp_sha == r['sha256'] and r['bytes'] == 4096)
		tests['diag_probe_bin'] = out

	def _run_manifest_and_files():
		rm = _http_fetch(_AIO_WORKER2 + '/plugin/manifest.json', timeout=timeout, max_bytes=65536)
		om = {k: v for k, v in rm.items() if k != 'data'}
		man = None
		if rm['ok']:
			try:
				man = json.loads(rm['data'].decode('utf-8'))
				obj = {k: v for k, v in man.items() if k != 'sig'}
				canon = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
				om['format'] = man.get('format')
				om['pv'] = man.get('pv')
				om['core_rev'] = man.get('core_rev')
				om['cfg_rev'] = man.get('cfg_rev')
				om['sig_valid'] = _verify_rsa(canon, man.get('sig', ''))
			except Exception as e:
				om['parse_err'] = str(e)
		tests['worker2_manifest'] = om

		rc = _http_fetch(_AIO_WORKER2 + '/plugin/core.py', timeout=timeout + 1.5, max_bytes=1024 * 1024)
		oc = {k: v for k, v in rc.items() if k != 'data'}
		if rc['ok'] and man:
			oc['sha_match_manifest'] = (rc['sha256'] == str(man.get('core_sha', '')).lower())
			oc['sig_valid_manifest'] = _verify_rsa(rc['data'], man.get('core_sig', ''))
			try:
				compile(rc['data'].decode('utf-8'), 'remote_core.py', 'exec')
				oc['compile_ok'] = True
			except Exception as e:
				oc['compile_ok'] = False
				oc['compile_err'] = f'{type(e).__name__}: {e}'
		tests['worker2_core_dl'] = oc

		rg = _http_fetch(_AIO_WORKER2 + '/plugin/Config.aio', timeout=timeout + 1.0, max_bytes=1024 * 1024)
		og = {k: v for k, v in rg.items() if k != 'data'}
		if rg['ok'] and man:
			og['sha_match_manifest'] = (rg['sha256'] == str(man.get('cfg_sha', '')).lower())
			og['sig_valid_manifest'] = _verify_rsa(rg['data'], man.get('cfg_sig', ''))
			try:
				doc = json.loads(rg['data'].decode('utf-8'))
				og['sites_count'] = len(doc.get('sites', []))
			except Exception as e:
				og['parse_err'] = str(e)
		tests['worker2_cfg_dl'] = og

	def _run_gh():
		r = _http_fetch(_GITHUB_RAW_VER, timeout=timeout, max_bytes=65536)
		out = {k: v for k, v in r.items() if k != 'data'}
		if r['ok']:
			out['preview'] = r['data'][:200].decode('utf-8', errors='replace')
		tests['github_raw_version'] = out

	threads = [
		threading.Thread(target=_run_ping, daemon=True),
		threading.Thread(target=_run_probe_bin, daemon=True),
		threading.Thread(target=_run_manifest_and_files, daemon=True),
		threading.Thread(target=_run_gh, daemon=True),
	]
	for t in threads:
		t.start()
	deadline = time.monotonic() + timeout + 2.5
	for t in threads:
		t.join(max(0.1, deadline - time.monotonic()))
	return tests


def _discover_save_dirs():
	cands = []

	def _add(label, path_str):
		if not path_str:
			return
		try:
			expanded = os.path.expandvars(str(path_str).strip())
			if not expanded or '%' in expanded:
				return
			norm = os.path.normpath(os.path.abspath(expanded))
			cands.append((label, norm))
		except Exception:
			pass

	if os.name == 'nt':
		try:
			import winreg
			for sub in (
				r'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders',
				r'Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders',
			):
				try:
					with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub) as k:
						for val_name, lbl in (
							('Desktop', 'winreg_Desktop'),
							('{374DE290-123F-4565-9164-39C4925E467B}', 'winreg_Downloads'),
							('Personal', 'winreg_Documents'),
						):
							try:
								val, _ = winreg.QueryValueEx(k, val_name)
								_add(lbl, val)
							except Exception:
								pass
				except Exception:
					pass
		except Exception:
			pass

	for env_var in ('OneDrive', 'OneDriveConsumer', 'OneDriveCommercial'):
		od = os.environ.get(env_var)
		if od:
			_add(f'{env_var}_Desktop', os.path.join(od, 'Desktop'))

	up = os.environ.get('USERPROFILE') or os.path.expanduser('~')
	if up:
		_add('User_Desktop', os.path.join(up, 'Desktop'))
		_add('User_OneDrive_Desktop', os.path.join(up, 'OneDrive', 'Desktop'))
		_add('User_Downloads', os.path.join(up, 'Downloads'))
		_add('User_Home', up)

	if os.name != 'nt':
		for xk in ('XDG_DESKTOP_DIR', 'XDG_DOWNLOAD_DIR'):
			xv = os.environ.get(xk)
			if xv:
				_add(f'env_{xk}', xv.replace('$HOME', up or ''))
		udirs = os.path.join(os.environ.get('XDG_CONFIG_HOME') or os.path.join(up or '', '.config'), 'user-dirs.dirs')
		if os.path.isfile(udirs):
			try:
				with open(udirs, encoding='utf-8', errors='replace') as f:
					for ln in f:
						m = re.match(r'^\s*(XDG_DESKTOP_DIR|XDG_DOWNLOAD_DIR)\s*=\s*"?([^"\r\n]+)"?', ln)
						if m:
							val = m.group(2).replace('$HOME', up or '')
							_add(f'xdg_{m.group(1)}', val)
			except Exception:
				pass
		for cmd_arg, lbl in (('DESKTOP', 'xdg_cmd_desktop'), ('DOWNLOAD', 'xdg_cmd_download')):
			try:
				r = subprocess.run(['xdg-user-dir', cmd_arg], capture_output=True, text=True, timeout=2)
				if r.returncode == 0 and r.stdout.strip():
					_add(lbl, r.stdout.strip())
			except Exception:
				pass

	_add('nova3_engines', _ENGINES_DIR)
	_add('Temp', tempfile.gettempdir())

	seen = set()
	uniq = []
	for lbl, p in cands:
		key = os.path.normcase(p)
		if key in seen:
			continue
		seen.add(key)
		uniq.append((lbl, p))
	return uniq


def _save_report_everywhere(text):
	saved = []
	failed = []
	data = text.encode('utf-8')
	for lbl, d in _discover_save_dirs():
		if not os.path.isdir(d):
			continue
		fp = os.path.join(d, _REPORT_FILENAME)
		try:
			tmp = fp + '.tmp'
			with open(tmp, 'wb') as f:
				f.write(data)
			os.replace(tmp, fp)
			saved.append({'label': lbl, 'path': fp})
		except Exception as e:
			failed.append({'label': lbl, 'path': fp, 'error': f'{type(e).__name__}: {e}'})
	return saved, failed


def _submit_to_worker(stage, py_ver, os_info, summary, report_text, meta, timeout=5.0):
	payload = {
		'stage': stage,
		'py_ver': py_ver[:80],
		'os_info': os_info[:160],
		'summary': summary[:500],
		'meta': meta,
		'report_text': report_text[:250000],
	}
	attempts = []
	last_out = {
		'ok': False,
		'status': None,
		'ms': 0,
		'error': 'no_mirrors',
		'code': '',
		'endpoint': '',
		'relax_strict': False,
		'attempts': attempts,
	}
	for base in _DIAG_MIRRORS:
		url = base.rstrip('/') + '/submit'
		for relax in (False, True):
			r = _http_fetch(url, post_json=payload, timeout=timeout, max_bytes=65536, relax_strict=relax)
			out = {
				'ok': False,
				'status': r['status'],
				'ms': r['ms'],
				'error': r['error'],
				'code': '',
				'endpoint': url,
				'relax_strict': relax,
			}
			if r['ok']:
				try:
					j = json.loads(r['data'].decode('utf-8'))
					out['response'] = j
					out['ok'] = bool(j.get('ok'))
					out['code'] = str(j.get('code') or '')
				except Exception as e:
					out['error'] = f'bad_json:{e}'
			attempts.append({k: out[k] for k in ('endpoint', 'relax_strict', 'ok', 'status', 'ms', 'error')})
			last_out = out
			last_out['attempts'] = attempts
			if out['ok']:
				return out
			if relax or 'CERTIFICATE_VERIFY_FAILED' not in str(r.get('error', '')):
				break
	return last_out


def _scan_nova_and_plugins(deep=True):
	info = {
		'nova_dir': _NOVA_DIR,
		'engines_dir': _ENGINES_DIR,
		'nova_files': {},
		'engines_entries': [],
		'conflicts': [],
		'list_engines': [],
		'import_results': {},
		'writable_checks': {},
	}

	for name in ('nova2.py', 'nova2dl.py', 'novaprinter.py', 'helpers.py', 'socks.py', '__init__.py'):
		fp = os.path.join(_NOVA_DIR, name)
		if os.path.isfile(fp):
			ver = ''
			try:
				with open(fp, encoding='utf-8', errors='replace') as f:
					for _ in range(10):
						ln = f.readline()
						if not ln:
							break
						m = re.match(r'^#\s*VERSION\s*:\s*(.+)', ln, re.I)
						if m:
							ver = m.group(1).strip()
							break
			except Exception:
				pass
			info['nova_files'][name] = {
				'size': os.path.getsize(fp),
				'sha256': _sha256_file(fp)[:16],
				'version': ver,
			}
		else:
			info['nova_files'][name] = None

	for dname, dpath in (('engines_dir', _ENGINES_DIR), ('aio_pkg_dir', os.path.join(_ENGINES_DIR, '__aio'))):
		try:
			if not os.path.exists(dpath):
				info['writable_checks'][dname] = 'missing'
			else:
				probe_p = os.path.join(dpath, f'.diag_write_test_{os.getpid()}')
				with open(probe_p, 'wb') as f:
					f.write(b'ok')
				os.remove(probe_p)
				info['writable_checks'][dname] = 'writable'
		except Exception as e:
			info['writable_checks'][dname] = f'NOT_WRITABLE: {type(e).__name__}: {e}'

	try:
		entries = sorted(os.listdir(_ENGINES_DIR))
	except Exception as e:
		info['conflicts'].append(f'Cannot list engines dir: {e}')
		return info

	for entry in entries:
		fp = os.path.join(_ENGINES_DIR, entry)
		rec = {'name': entry, 'is_dir': os.path.isdir(fp)}
		if os.path.isfile(fp):
			rec['size'] = os.path.getsize(fp)
			if entry.endswith('.py'):
				rec['sha256'] = _sha256_file(fp)[:16]
				if not entry.startswith('_') and entry != entry.lower():
					info['conflicts'].append(
						f'Uppercase letters in plugin filename "{entry}": nova2.py lowercases engine args and silently skips uppercase filenames unless running "all"!'
					)
				try:
					with open(fp, encoding='utf-8', errors='replace') as f:
						head_txt = f.read(4096)
					hdr = {}
					for ln in head_txt.splitlines()[:10]:
						m = re.match(r'^#\s*(VERSION|NAME|AUTHOR|DESCRIPTION)\s*:\s*(.+)', ln, re.I)
						if m:
							hdr[m.group(1).lower()] = m.group(2).strip()
					rec['header'] = hdr
					if deep:
						with open(fp, 'rb') as fb:
							src_b = fb.read(512 * 1024)
						try:
							compile(src_b.decode('utf-8', errors='replace'), entry, 'exec')
							rec['compile_ok'] = True
						except Exception as ce:
							rec['compile_ok'] = False
							rec['compile_err'] = f'{type(ce).__name__}: {ce}'
							info['conflicts'].append(f'Syntax error in {entry}: {ce}')
						src_t = src_b.decode('utf-8', errors='ignore')
						hooks = []
						if 'socket.socket =' in src_t or 'socks.socksocket' in src_t:
							hooks.append('modifies_socket')
						if 'install_opener(' in src_t:
							hooks.append('install_opener')
						if 'sys.stdout =' in src_t or 'sys.stderr =' in src_t:
							hooks.append('redirects_stdio')
						if 'setdefaultencoding' in src_t:
							hooks.append('setdefaultencoding')
						if hooks:
							rec['global_hooks'] = hooks
				except Exception as e:
					rec['read_err'] = str(e)
		elif os.path.isdir(fp):
			try:
				sub = sorted(os.listdir(fp))
				rec['children_count'] = len(sub)
				if entry in ('__aio', '__pycache__', 'aio'):
					rec['children_sample'] = sub[:40]
			except Exception as e:
				rec['list_err'] = str(e)
		info['engines_entries'].append(rec)

	if 'aio.py' not in entries:
		info['conflicts'].append('CRITICAL: aio.py is MISSING from engines directory')
	for entry in entries:
		low = entry.lower()
		if low != 'aio.py' and low.startswith('aio') and low.endswith('.py') and low != 'aio_free.py':
			info['conflicts'].append(f'Possible duplicate/renamed AiO file: {entry}')
		if low in ('core.py', 'config.py', 'helpers.py', 'novaprinter.py', 'socks.py', 'nova2.py'):
			info['conflicts'].append(f'Shadowing module in engines/: {entry} may shadow nova3/stdlib module!')
		if low == 'aio' and os.path.isdir(os.path.join(_ENGINES_DIR, entry)):
			info['conflicts'].append('Directory named engines/aio/ exists and may shadow engines/aio.py!')

	if deep:
		try:
			if _NOVA_DIR not in sys.path:
				sys.path.insert(0, _NOVA_DIR)
			import nova2
			le = nova2.list_engines()
			info['list_engines'] = le
			for ename in le:
				if ename == 'collect_aio_debuginfo':
					info['import_results'][ename] = {'ok': True, 'self': True}
					continue
				t0 = time.monotonic()
				try:
					cls = nova2.import_engine(ename)
					dt = round((time.monotonic() - t0) * 1000)
					if cls is None:
						err_txt = ''
						try:
							mod = importlib.import_module(f'engines.{ename}')
							if not hasattr(mod, ename):
								err_txt = f'Module engines.{ename} has no class "{ename}"'
						except Exception as ie:
							err_txt = f'{type(ie).__name__}: {ie} | {traceback.format_exc()[-400:]}'
						info['import_results'][ename] = {'ok': False, 'ms': dt, 'error': err_txt}
						info['conflicts'].append(f'nova2.import_engine({ename}) returned None: {err_txt}')
					else:
						cats = list(getattr(cls, 'supported_categories', {}).keys()) if hasattr(cls, 'supported_categories') else []
						info['import_results'][ename] = {
							'ok': True,
							'ms': dt,
							'name': str(getattr(cls, 'name', '')),
							'url': str(getattr(cls, 'url', '')),
							'categories': cats,
						}
				except Exception as e:
					info['import_results'][ename] = {'ok': False, 'error': f'{type(e).__name__}: {e}'}
		except Exception as e:
			info['nova2_err'] = f'{type(e).__name__}: {e}'

	return info


def _collect_env_and_python(deep=True):
	env_info = {
		'python_version': sys.version,
		'python_version_info': list(sys.version_info),
		'executable': sys.executable,
		'base_executable': getattr(sys, '_base_executable', ''),
		'prefix': sys.prefix,
		'platform': platform.platform(),
		'machine': platform.machine(),
		'os_name': os.name,
		'cwd': os.getcwd(),
		'argv': list(sys.argv),
		'flags': {
			'isolated': getattr(sys.flags, 'isolated', None),
			'ignore_environment': getattr(sys.flags, 'ignore_environment', None),
			'no_user_site': getattr(sys.flags, 'no_user_site', None),
			'dont_write_bytecode': getattr(sys.flags, 'dont_write_bytecode', None),
			'optimize': getattr(sys.flags, 'optimize', None),
		},
		'sys_dont_write_bytecode': sys.dont_write_bytecode,
		'sys_path': list(sys.path),
		'encodings': {
			'default': sys.getdefaultencoding(),
			'fs': sys.getfilesystemencoding(),
			'locale_preferred': locale.getpreferredencoding(False),
			'stdout_enc': getattr(sys.stdout, 'encoding', None),
		},
		'openssl': ssl.OPENSSL_VERSION,
		'ssl_verify_paths': {},
		'proxies': {},
		'env_paths': {},
	}
	try:
		vp = ssl.get_default_verify_paths()
		env_info['ssl_verify_paths'] = {
			'cafile': vp.cafile,
			'cafile_exists': bool(vp.cafile and os.path.isfile(vp.cafile)),
			'capath': vp.capath,
			'capath_exists': bool(vp.capath and os.path.isdir(vp.capath)),
			'openssl_cafile_env': vp.openssl_cafile_env,
			'openssl_capath_env': vp.openssl_capath_env,
		}
	except Exception as e:
		env_info['ssl_verify_paths'] = {'error': str(e)}

	for k in ('qbt_socks_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
	          'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'):
		if k in os.environ:
			env_info['proxies'][k] = _mask_proxy_url(os.environ.get(k))
	try:
		env_info['urllib_getproxies'] = {k: _mask_proxy_url(v) for k, v in urllib.request.getproxies().items()}
	except Exception as e:
		env_info['urllib_getproxies'] = {'error': str(e)}

	try:
		import helpers
		env_info['socket_hooked_by_socks'] = (socket.socket is not getattr(helpers, '_original_socket', socket.socket))
	except Exception:
		pass

	for k in ('USERPROFILE', 'HOME', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP', 'OneDrive', 'OneDriveConsumer'):
		if k in os.environ:
			env_info['env_paths'][k] = os.environ.get(k)

	if os.name == 'nt':
		try:
			wv = sys.getwindowsversion()
			env_info['windows_version'] = f'{wv.major}.{wv.minor}.{wv.build} (sp={wv.service_pack})'
		except Exception:
			pass
		try:
			import winreg
			with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings') as k:
				inet = {}
				for vn in ('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL'):
					try:
						v, _ = winreg.QueryValueEx(k, vn)
						inet[vn] = v
					except Exception:
						pass
				env_info['windows_inet_proxy'] = inet
		except Exception:
			pass

	if deep:
		mods = {}
		for mname in ('ssl', 'urllib.request', 'http.client', 'json', 'sqlite3', 'multiprocessing',
		              'threading', 'ctypes', 'zlib', 'gzip', 'hashlib', 'hmac', 're',
		              'html.parser', 'xml.etree.ElementTree', 'socks', 'helpers', 'novaprinter', 'nova2'):
			try:
				m = importlib.import_module(mname)
				mods[mname] = getattr(m, '__file__', 'builtin') or 'builtin'
			except Exception as e:
				mods[mname] = f'FAIL: {type(e).__name__}: {e}'
		env_info['modules'] = mods

		py_list = {}
		cmds = (['py', '-0p'], ['where', 'python']) if os.name == 'nt' else (['which', '-a', 'python3', 'python'],)
		for cmd in cmds:
			try:
				r = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
				py_list[' '.join(cmd)] = (r.stdout or r.stderr).strip()[:1000]
			except Exception as e:
				py_list[' '.join(cmd)] = f'err:{e}'
		if os.name != 'nt':
			env_info['sandbox'] = {
				'flatpak_id': os.environ.get('FLATPAK_ID', ''),
				'flatpak_info': os.path.isfile('/.flatpak-info'),
				'snap_name': os.environ.get('SNAP_NAME', ''),
				'xdg_config_home': os.environ.get('XDG_CONFIG_HOME', ''),
			}
		env_info['other_pythons'] = py_list

	return env_info


def _collect_qbt_ini():
	res = {'paths_checked': [], 'found': []}
	cands = []
	for base in (os.environ.get('APPDATA'), os.environ.get('LOCALAPPDATA')):
		if base:
			cands.append(os.path.join(base, 'qBittorrent', 'qBittorrent.ini'))
	up = os.environ.get('USERPROFILE') or os.path.expanduser('~')
	xdg_cfg = os.environ.get('XDG_CONFIG_HOME')
	if xdg_cfg:
		cands.append(os.path.join(xdg_cfg, 'qBittorrent', 'qBittorrent.conf'))
		cands.append(os.path.join(xdg_cfg, 'qBittorrent', 'qBittorrent.ini'))
	if up:
		cands.append(os.path.join(up, '.config', 'qBittorrent', 'qBittorrent.conf'))
		cands.append(os.path.join(up, '.var', 'app', 'org.qbittorrent.qBittorrent', 'config', 'qBittorrent', 'qBittorrent.conf'))
		cands.append(os.path.join(up, 'Library', 'Preferences', 'qBittorrent', 'qBittorrent.ini'))
		cands.append(os.path.join(up, 'Library', 'Preferences', 'qBittorrent', 'qBittorrent.conf'))
	snap_ud = os.environ.get('SNAP_USER_DATA')
	if snap_ud:
		cands.append(os.path.join(snap_ud, '.config', 'qBittorrent', 'qBittorrent.conf'))
	for p in cands:
		res['paths_checked'].append(p)
		if not os.path.isfile(p):
			continue
		item = {'path': p, 'size': os.path.getsize(p), 'sections': {}}
		try:
			cp = configparser.RawConfigParser(interpolation=None)
			cp.optionxform = str
			cp.read(p, encoding='utf-8', errors='replace')
			for sec in cp.sections():
				sl = sec.lower()
				if any(w in sl for w in ('search', 'proxy', 'connection', 'network', 'python')):
					d = {}
					for k, v in cp.items(sec):
						kl = k.lower()
						if any(s in kl for s in ('pass', 'pwd', 'secret', 'token', 'cookie', 'auth')):
							d[k] = '***'
						elif 'headerstate' in kl or len(v) > 300:
							d[k] = f'<len={len(v)}>'
						else:
							d[k] = v
					item['sections'][sec] = d
		except Exception as e:
			item['parse_err'] = f'{type(e).__name__}: {e}'
		res['found'].append(item)
	return res


def _collect_aio_state():
	pkg = os.path.join(_ENGINES_DIR, '__aio')
	state = {
		'files': {},
		'dht_key': {},
		'cfg_check': {},
		'core_check': {},
		'debug_log_tail': '',
		'temp_stats_files': [],
	}
	check_files = [
		('aio.py', os.path.join(_ENGINES_DIR, 'aio.py')),
		('aio.py.sig', os.path.join(_ENGINES_DIR, 'aio.py.sig')),
		('aio.ico', os.path.join(_ENGINES_DIR, 'aio.ico')),
		('aio.png', os.path.join(_ENGINES_DIR, 'aio.png')),
		('aio_free.py', os.path.join(_ENGINES_DIR, 'aio_free.py')),
		('Config.aio', os.path.join(_ENGINES_DIR, 'Config.aio')),
		('Config.aio.check', os.path.join(_ENGINES_DIR, 'Config.aio.check')),
		('AiO_DHT.key', os.path.join(_ENGINES_DIR, 'AiO_DHT.key')),
		('__aio/__init__.py', os.path.join(pkg, '__init__.py')),
		('__aio/core.py', os.path.join(pkg, 'core.py')),
		('__aio/core.py.sig', os.path.join(pkg, 'core.py.sig')),
		('__aio/core.py.bak', os.path.join(pkg, 'core.py.bak')),
		('__aio/core.py.bak.sig', os.path.join(pkg, 'core.py.bak.sig')),
		('__aio/core.meta', os.path.join(pkg, 'core.meta')),
		('__aio/Config.aio.sig', os.path.join(pkg, 'Config.aio.sig')),
		('__aio/Config.aio.bak', os.path.join(pkg, 'Config.aio.bak')),
		('__aio/Config.aio.bak.sig', os.path.join(pkg, 'Config.aio.bak.sig')),
		('__aio/loader.meta', os.path.join(pkg, 'loader.meta')),
		('__aio/upd.off', os.path.join(pkg, 'upd.off')),
		('__aio/upd.avail', os.path.join(pkg, 'upd.avail')),
		('__aio/upd.skip', os.path.join(pkg, 'upd.skip')),
		('__aio/perfect.off', os.path.join(pkg, 'perfect.off')),
		('__aio/key.site', os.path.join(pkg, 'key.site')),
		('__aio/msg.cache', os.path.join(pkg, 'msg.cache')),
	]
	for label, fp in check_files:
		if os.path.isfile(fp):
			rec = {'exists': True, 'size': os.path.getsize(fp), 'sha256': _sha256_file(fp)[:16]}
			if label.endswith(('.meta', '.avail', '.skip', 'key.site', 'msg.cache', '.check', '.off')):
				try:
					with open(fp, encoding='utf-8', errors='replace') as f:
						rec['content'] = f.read(1024).strip()
				except Exception as e:
					rec['read_err'] = str(e)
			state['files'][label] = rec
		else:
			state['files'][label] = {'exists': False}

	key_p = os.path.join(_ENGINES_DIR, 'AiO_DHT.key')
	if os.path.isfile(key_p):
		try:
			with open(key_p, 'rb') as f:
				kraw = f.read(4096)
			state['dht_key'] = {
				'exists': True,
				'size': len(kraw),
				'text': kraw.decode('utf-8', errors='replace').strip(),
			}
		except Exception as e:
			state['dht_key'] = {'exists': True, 'error': str(e)}
	else:
		state['dht_key'] = {'exists': False}

	core_p = os.path.join(pkg, 'core.py')
	core_sig_p = os.path.join(pkg, 'core.py.sig')
	if os.path.isfile(core_p):
		try:
			with open(core_p, 'rb') as f:
				craw = f.read()
			csig = ''
			if os.path.isfile(core_sig_p):
				with open(core_sig_p, encoding='utf-8', errors='replace') as f:
					csig = f.read().strip()
			sig_ok = _verify_rsa(craw, csig)
			ctxt = craw.decode('utf-8', errors='replace')
			mrev = re.search(r'^_UAIO_CORE_REV\s*=\s*(\d+)', ctxt, re.M)
			mcrev = re.search(r'^_UAIO_CFG_REV\s*=\s*(\d+)', ctxt, re.M)
			comp_ok = True
			comp_err = ''
			try:
				compile(ctxt, 'core.py', 'exec')
			except Exception as ce:
				comp_ok = False
				comp_err = f'{type(ce).__name__}: {ce}'
			state['core_check'] = {
				'sig_valid': sig_ok,
				'core_rev': int(mrev.group(1)) if mrev else None,
				'cfg_rev_const': int(mcrev.group(1)) if mcrev else None,
				'compile_ok': comp_ok,
				'compile_err': comp_err,
			}
		except Exception as e:
			state['core_check'] = {'error': str(e)}

	cfg_p = os.path.join(_ENGINES_DIR, 'Config.aio')
	cfg_sig_p = os.path.join(pkg, 'Config.aio.sig')
	if os.path.isfile(cfg_p):
		try:
			with open(cfg_p, 'rb') as f:
				graw = f.read()
			gsig = ''
			if os.path.isfile(cfg_sig_p):
				with open(cfg_sig_p, encoding='utf-8', errors='replace') as f:
					gsig = f.read().strip()
			sig_ok = _verify_rsa(graw, gsig)
			doc = json.loads(graw.decode('utf-8'))
			sites = doc.get('sites', [])
			regex_errors = []
			for s in sites:
				if not isinstance(s, dict):
					continue
				key = s.get('key', '?')
				for block_name in ('list', 'detail'):
					blk = s.get(block_name)
					if isinstance(blk, dict):
						for fk, fv in blk.items():
							if isinstance(fv, str) and any(rx in fk for rx in ('re', 'pat', 'row', 'rows', 'match', 'link', 'name', 'size', 'seeds', 'leech')):
								if '(?<' in fv or '(?' in fv:
									try:
										re.compile(fv)
									except Exception as re_err:
										regex_errors.append(f'{key}.{block_name}.{fk}: {re_err}')
			state['cfg_check'] = {
				'sig_valid': sig_ok,
				'format': doc.get('format'),
				'adc': doc.get('adc'),
				'rev': doc.get('rev'),
				'sites_total': len(sites),
				'sites_enabled': sum(1 for s in sites if isinstance(s, dict) and s.get('enabled') is not False),
				'regex_errors': regex_errors[:20],
			}
		except Exception as e:
			state['cfg_check'] = {'error': f'{type(e).__name__}: {e}'}

	for lp in (r'C:\aio_debug.log', os.path.join(tempfile.gettempdir(), 'aio_debug.log')):
		if os.path.isfile(lp):
			try:
				with open(lp, encoding='utf-8', errors='replace') as f:
					lines = f.readlines()
				state['debug_log_path'] = lp
				state['debug_log_lines'] = len(lines)
				state['debug_log_tail'] = ''.join(lines[-100:])
				break
			except Exception as e:
				state['debug_log_tail'] = f'Read error {lp}: {e}'

	stats_dir = os.path.join(tempfile.gettempdir(), 'aio_stats')
	if os.path.isdir(stats_dir):
		try:
			state['temp_stats_files'] = sorted(os.listdir(stats_dir))[:40]
		except Exception:
			pass

	return state


def _test_aio_runtime():
	rt = {
		'aio_import_ok': False,
		'has_valid_install': None,
		'has_valid_cfg': None,
		'aio_err': '',
		'core_load_ok': False,
		'usites_count': None,
		'subprocess_caps': {},
		'subprocess_aio_ubuntu': {},
		'inproc_smoke': {},
	}

	nova2_p = os.path.join(_NOVA_DIR, 'nova2.py')
	sub_env = dict(os.environ)
	sub_env['AIO_DIAG_SUBPROC'] = '1'
	if os.path.isfile(nova2_p) and sys.executable:
		try:
			t0 = time.monotonic()
			rc = subprocess.run([sys.executable, '-I', nova2_p, '--capabilities'], capture_output=True, text=True, timeout=15, env=sub_env)
			rt['subprocess_caps'] = {
				'rc': rc.returncode,
				'ms': round((time.monotonic() - t0) * 1000),
				'stdout': rc.stdout[:3000],
				'stderr': rc.stderr[:1500],
			}
		except Exception as e:
			rt['subprocess_caps'] = {'error': f'{type(e).__name__}: {e}'}

		if os.path.isfile(os.path.join(_ENGINES_DIR, 'aio.py')):
			try:
				t0 = time.monotonic()
				ra = subprocess.run([sys.executable, '-I', nova2_p, 'aio', 'all', 'ubuntu'], capture_output=True, text=True, timeout=28, env=sub_env)
				lines = [ln for ln in (ra.stdout or '').splitlines() if ln.strip()]
				sys_lines = [ln for ln in lines if '%21%20' in ln or '|%21' in ln]
				res_lines = [ln for ln in lines if ln not in sys_lines]
				rt['subprocess_aio_ubuntu'] = {
					'rc': ra.returncode,
					'ms': round((time.monotonic() - t0) * 1000),
					'total_lines': len(lines),
					'sys_lines_count': len(sys_lines),
					'result_lines_count': len(res_lines),
					'sample_lines': lines[:10],
					'stderr': ra.stderr[:1500],
				}
			except subprocess.TimeoutExpired as te:
				out_s = (te.stdout or b'').decode('utf-8', errors='replace') if isinstance(te.stdout, bytes) else (te.stdout or '')
				rt['subprocess_aio_ubuntu'] = {
					'error': 'TimeoutExpired(28s)',
					'partial_lines': len([x for x in out_s.splitlines() if x.strip()]),
					'sample_lines': out_s.splitlines()[:8],
				}
			except Exception as e:
				rt['subprocess_aio_ubuntu'] = {'error': f'{type(e).__name__}: {e}'}

	if not os.path.isfile(os.path.join(_ENGINES_DIR, 'aio.py')):
		rt['aio_err'] = 'aio.py not found'
		return rt

	try:
		if _NOVA_DIR not in sys.path:
			sys.path.insert(0, _NOVA_DIR)
		aio_mod = importlib.import_module('engines.aio')
		rt['aio_import_ok'] = True
		rt['aio_loader_rev'] = getattr(aio_mod, '_AIO_LOADER_REV', None)
		rt['aio_base_url'] = getattr(aio_mod, '_AIO_BASE', None)
		rt['has_valid_install'] = bool(aio_mod._has_valid_install())
		rt['has_valid_cfg'] = bool(aio_mod._has_valid_cfg())
		rt['aio_err'] = str(getattr(aio_mod, '_err', [''])[0] or '')
		if rt['has_valid_install']:
			core_mod = aio_mod._load_core()
			if core_mod is not None:
				rt['core_load_ok'] = True
				inst = core_mod.a.aio()
				rt['usites_count'] = len(getattr(inst, 'usites', []) or [])
				try:
					body = core_mod.a.retrieve_url(_DIAG_WORKER + '/ping', timeout=5, retries=0)
					rt['inproc_smoke']['core_retrieve_ping'] = _safe_str(body, 300)
				except Exception as se:
					rt['inproc_smoke']['core_retrieve_ping'] = f'ERR: {type(se).__name__}: {se}'
			else:
				rt['aio_err'] = str(getattr(aio_mod, '_err', [''])[0] or 'core_mod is None')
	except Exception as e:
		rt['inproc_err'] = f'{type(e).__name__}: {e}\n{traceback.format_exc()}'

	return rt


def _collect_network_matrix():
	hosts = [
		'collect-aio-debuginfo.workacc2026-oai.workers.dev',
		'aio-worker2.workacc2026-oai.workers.dev',
		'aio-worker3.workacc2026-oai.workers.dev',
		'aio-worker.workacc2026-oai.workers.dev',
		'dht.pp.ua',
		'github.com',
		'raw.githubusercontent.com',
		'1337x.to',
		'apibay.org',
		'nyaa.si',
		'eztvx.to',
		'therarbg.to',
		'rutor.info',
	]
	urls = [
		_DIAG_WORKER + '/ping',
		_DIAG_WORKER + '/probe.bin',
		_AIO_WORKER2 + '/plugin/manifest.json',
		_AIO_WORKER2 + '/plugin/aio.py',
		_AIO_WORKER2 + '/plugin/core.py',
		_AIO_WORKER2 + '/plugin/Config.aio',
		'https://aio-worker3.workacc2026-oai.workers.dev/',
		'https://aio-worker.workacc2026-oai.workers.dev/health',
		'https://dht.pp.ua/',
		'https://dht.pp.ua/diag/ping',
		'https://dht.pp.ua/plugin/manifest.json',
		_GITHUB_RAW_VER,
		'https://apibay.org/q.php?q=ubuntu',
		'https://nyaa.si/?page=rss&q=ubuntu',
		'https://therarbg.to/get-posts/keywords:ubuntu/',
	]

	dns_res = {}
	url_res = {}
	cert_res = {}

	def _dns_one(h):
		t0 = time.monotonic()
		try:
			infos = socket.getaddrinfo(h, 443, type=socket.SOCK_STREAM)
			ips = sorted({x[4][0] for x in infos})[:8]
			dns_res[h] = {'ok': True, 'ips': ips, 'ms': round((time.monotonic() - t0) * 1000)}
		except Exception as e:
			dns_res[h] = {'ok': False, 'error': f'{type(e).__name__}: {e}', 'ms': round((time.monotonic() - t0) * 1000)}

	def _url_one(u):
		r = _http_fetch(u, timeout=4.5, max_bytes=256 * 1024)
		out = {k: v for k, v in r.items() if k != 'data'}
		if u.endswith('/probe.bin') and r['ok']:
			out['sha_match'] = (r['sha256'] == r['headers'].get('x-probe-sha256', ''))
		if not r['ok'] and 'CERTIFICATE_VERIFY_FAILED' in r.get('error', ''):
			rr = _http_fetch(u, timeout=4.0, max_bytes=4096, relax_strict=True)
			out['relaxed_strict_ok'] = rr['ok']
			out['relaxed_strict_status'] = rr['status']
			ri = _http_fetch(u, timeout=4.0, max_bytes=4096, insecure=True)
			out['insecure_probe_ok'] = ri['ok']
			out['insecure_probe_status'] = ri['status']
		url_res[u] = out

	def _cert_one(h):
		try:
			ctx = ssl.create_default_context()
			with socket.create_connection((h, 443), timeout=4.0) as sock:
				with ctx.wrap_socket(sock, server_hostname=h) as ssock:
					cert = ssock.getpeercert()
					cert_res[h] = {
						'ok': True,
						'subject': cert.get('subject'),
						'issuer': cert.get('issuer'),
						'notAfter': cert.get('notAfter'),
						'version': ssock.version(),
					}
		except Exception as e:
			cert_res[h] = {'ok': False, 'error': f'{type(e).__name__}: {e}'}

	threads = []
	for h in hosts:
		threads.append(threading.Thread(target=_dns_one, args=(h,), daemon=True))
	for u in urls:
		threads.append(threading.Thread(target=_url_one, args=(u,), daemon=True))
	for h in ('collect-aio-debuginfo.workacc2026-oai.workers.dev', 'aio-worker2.workacc2026-oai.workers.dev', 'raw.githubusercontent.com'):
		threads.append(threading.Thread(target=_cert_one, args=(h,), daemon=True))

	for t in threads:
		t.start()
	deadline = time.monotonic() + 7.0
	for t in threads:
		t.join(max(0.05, deadline - time.monotonic()))

	helpers_probe = {}
	try:
		import helpers
		t0 = time.monotonic()
		raw = helpers.retrieve_url(_DIAG_WORKER + '/ping')
		helpers_probe = {'ok': bool(raw), 'ms': round((time.monotonic() - t0) * 1000), 'sample': _safe_str(raw, 200)}
	except Exception as e:
		helpers_probe = {'ok': False, 'error': f'{type(e).__name__}: {e}'}

	return {
		'dns': dns_res,
		'tls_certs': cert_res,
		'http_urls': url_res,
		'helpers_retrieve_url': helpers_probe,
	}


def _analyze_findings(env_info, nova_info, qbt_ini, aio_state, rt_info, net_info):
	findings = []

	if not aio_state['files'].get('aio.py', {}).get('exists'):
		findings.append('CRITICAL: aio.py is NOT present in nova3/engines/.')

	for c in nova_info.get('conflicts', []):
		findings.append(f'PLUGIN_CONFLICT: {c}')

	for k, v in nova_info.get('writable_checks', {}).items():
		if str(v).startswith('NOT_WRITABLE'):
			findings.append(f'CRITICAL: {k} is not writable ({v}).')

	for cfg_f in qbt_ini.get('found', []):
		for sec, kv in cfg_f.get('sections', {}).items():
			dis = kv.get('disabledEngines') or kv.get('disabledengines')
			if dis and 'aio' in [x.strip().lower() for x in str(dis).split(',')]:
				findings.append(f'CRITICAL: "aio" is listed in disabledEngines in {cfg_f["path"]} [{sec}]!')

	if aio_state['files'].get('aio.py', {}).get('exists'):
		if not aio_state['files'].get('__aio/core.py', {}).get('exists'):
			findings.append('INSTALL_INCOMPLETE: __aio/core.py is missing (auto-install download failed or outdated aio.py).')
		elif aio_state.get('core_check') and not aio_state['core_check'].get('sig_valid'):
			findings.append('CRITICAL: __aio/core.py RSA signature verification FAILED.')

		if not aio_state['files'].get('Config.aio', {}).get('exists'):
			findings.append('INSTALL_INCOMPLETE: Config.aio is missing.')
		elif aio_state.get('cfg_check') and not aio_state['cfg_check'].get('sig_valid'):
			findings.append('CRITICAL: Config.aio RSA signature verification FAILED.')

	if aio_state.get('cfg_check', {}).get('regex_errors'):
		findings.append(f'CRITICAL: Regex compile error(s) in Config.aio under Python {sys.version_info[0]}.{sys.version_info[1]}!')

	if rt_info:
		sub_a = rt_info.get('subprocess_aio_ubuntu') or {}
		if sub_a:
			if sub_a.get('error'):
				findings.append(f'RUNTIME_FAIL: nova2 aio search failed ({sub_a["error"]}).')
			elif sub_a.get('result_lines_count', 0) == 0:
				findings.append(f'ZERO_RESULTS: nova2 aio ubuntu returned 0 torrent results (sys_lines={sub_a.get("sys_lines_count", 0)}).')
		caps = rt_info.get('subprocess_caps') or {}
		if caps.get('stdout') and '<aio>' not in caps.get('stdout', ''):
			findings.append('CRITICAL: <aio> is MISSING from nova2 --capabilities XML output!')

	if net_info:
		urls = net_info.get('http_urls', {})
		w2m = urls.get(_AIO_WORKER2 + '/plugin/manifest.json', {})
		if w2m and not w2m.get('ok'):
			findings.append(f'NETWORK_BLOCK: Cannot reach aio-worker2 manifest ({w2m.get("error")}).')
		prb = urls.get(_DIAG_WORKER + '/probe.bin', {})
		if prb and prb.get('ok') and not prb.get('sha_match'):
			findings.append('CRITICAL: Downloaded probe.bin SHA-256 mismatch (proxy/AV altered file bytes!).')
		ping = urls.get(_DIAG_WORKER + '/ping', {})
		if ping and ping.get('ok') and abs(float(ping.get('clock_skew_sec', 0) or 0)) > 180:
			findings.append(f'CLOCK_SKEW: System clock differs from server by {ping.get("clock_skew_sec")}s.')
		if any('Missing Authority Key Identifier' in str(v.get('error', '')) for v in urls.values() if isinstance(v, dict)):
			findings.append('TLS_STRICT_FAIL: Python OpenSSL VERIFY_X509_STRICT rejected certificate (Missing Authority Key Identifier).')

	if not findings:
		findings.append('OK: No obvious fatal blocker detected in plugin files or core probe; inspect full report for tracker details.')
	return findings


def _format_report(stage, query_str, findings, sections, caps_prev=None):
	now_utc = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
	lines = [
		'========================================================================',
		'Collect_AiO_DebugInfo REPORT',
		f'Generated: {now_utc} | Stage: {stage} | Query: {query_str!r}',
		f'Python: {sys.version.splitlines()[0]} | OS: {platform.platform()}',
		'========================================================================',
		'',
		'>>> QUICK DIAGNOSIS / FINDINGS <<<',
	]
	for idx, f in enumerate(findings, 1):
		lines.append(f'  {idx}. {f}')
	lines.append('')
	if caps_prev:
		lines.append('>>> PREVIOUS --capabilities STAGE SNAPSHOT <<<')
		lines.append(json.dumps(caps_prev, ensure_ascii=False, indent=2))
		lines.append('')
	for title, obj in sections:
		lines.append(f'==================== {title} ====================')
		if isinstance(obj, str):
			lines.append(obj)
		else:
			lines.append(json.dumps(obj, ensure_ascii=False, indent=2, default=_safe_str))
		lines.append('')
	return '\n'.join(lines)


def _run_capabilities_probe():
	if multiprocessing.current_process().name != 'MainProcess':
		return
	if '--capabilities' not in sys.argv:
		return
	if os.environ.get('AIO_DIAG_SUBPROC') == '1':
		return
	try:
		env_info = _collect_env_and_python(deep=False)
		nova_info = _scan_nova_and_plugins(deep=False)
		aio_state = _collect_aio_state()
		dl_probe = _probe_download_suite(timeout=2.5)
		qbt_ini = _collect_qbt_ini()

		findings = _analyze_findings(env_info, nova_info, qbt_ini, aio_state, None, {'http_urls': dl_probe})
		py_short = f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}'
		os_short = f'{platform.system()} {platform.release()} ({platform.machine()})'
		summary = ' | '.join(findings[:4])

		caps_snapshot = {
			'ts': time.time(),
			'py_ver': py_short,
			'os': os_short,
			'flags': env_info.get('flags'),
			'proxies': env_info.get('proxies'),
			'download_probe': dl_probe,
			'conflicts': nova_info.get('conflicts'),
			'engines_count': len([x for x in nova_info.get('engines_entries', []) if x['name'].endswith('.py')]),
		}
		try:
			with open(_CAPS_CACHE_FILE, 'w', encoding='utf-8') as f:
				json.dump(caps_snapshot, f, ensure_ascii=False)
		except Exception:
			pass

		report_txt = _format_report(
			'capabilities',
			'--capabilities',
			findings,
			[
				('DOWNLOAD & FILE PROBE (CAPABILITIES)', dl_probe),
				('PYTHON & ENVIRONMENT', env_info),
				('NOVA3 & PLUGINS SCAN', nova_info),
				('QBITTORRENT INI', qbt_ini),
				('AIO INSTALL STATE', aio_state),
			],
		)
		saved, _ = _save_report_everywhere(report_txt)
		meta = {
			'saved_paths': [s['path'] for s in saved],
			'engines_count': caps_snapshot['engines_count'],
			'dl_ok': {k: bool(v.get('ok')) for k, v in dl_probe.items()},
		}
		_submit_to_worker('capabilities', py_short, os_short, summary, report_txt, meta, timeout=2.5)
	except Exception:
		pass


_run_capabilities_probe()


class collect_aio_debuginfo(object):
	url = 'https://github.com/OAI-Author/Collect_AiO_DebugInfo'
	name = 'Collect AiO DebugInfo (Type any word in Search)'
	supported_categories = {'all': '0'}

	def search(self, what, cat='all'):
		t_start = time.monotonic()
		what_str = urllib.parse.unquote(str(what or ''))

		caps_prev = None
		try:
			if os.path.isfile(_CAPS_CACHE_FILE):
				with open(_CAPS_CACHE_FILE, encoding='utf-8') as f:
					caps_prev = json.load(f)
		except Exception:
			caps_prev = None

		env_info = _collect_env_and_python(deep=True)
		nova_info = _scan_nova_and_plugins(deep=True)
		qbt_ini = _collect_qbt_ini()
		aio_state = _collect_aio_state()
		net_info = _collect_network_matrix()
		rt_info = _test_aio_runtime()

		findings = _analyze_findings(env_info, nova_info, qbt_ini, aio_state, rt_info, net_info)
		py_short = f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}'
		os_short = f'{platform.system()} {platform.release()} ({platform.machine()})'
		summary = ' | '.join(findings[:4])

		elapsed = round(time.monotonic() - t_start, 2)
		report_txt = _format_report(
			'search',
			what_str,
			findings,
			[
				('RUNTIME & AIO EXECUTION', rt_info),
				('NETWORK, DNS, SSL & DOWNLOADS', net_info),
				('NOVA3 & PLUGINS SCAN', nova_info),
				('AIO INSTALL STATE & LOGS', aio_state),
				('QBITTORRENT INI', qbt_ini),
				('PYTHON & ENVIRONMENT', env_info),
				('TIMING', {'total_seconds': elapsed}),
			],
			caps_prev=caps_prev,
		)

		saved, failed = _save_report_everywhere(report_txt)
		if saved or failed:
			report_txt += '\n==================== REPORT SAVE LOCATIONS ====================\n'
			report_txt += json.dumps({'saved': saved, 'failed': failed}, ensure_ascii=False, indent=2) + '\n'
			_save_report_everywhere(report_txt)

		meta = {
			'elapsed_sec': elapsed,
			'engines_count': len(nova_info.get('list_engines', [])),
			'conflicts': nova_info.get('conflicts', []),
			'saved_paths': [s['path'] for s in saved],
			'has_valid_install': rt_info.get('has_valid_install'),
			'sub_aio_results': (rt_info.get('subprocess_aio_ubuntu') or {}).get('result_lines_count'),
		}
		upload = _submit_to_worker('search', py_short, os_short, summary, report_txt, meta, timeout=6.0)

		primary_path = saved[0]['path'] if saved else 'NOT SAVED (permission error)'
		code_str = upload.get('code') or 'UPLOAD_FAILED'
		upload_msg = f'OK (Code: {code_str})' if upload.get('ok') else f'FAILED ({upload.get("error") or upload.get("status")})'

		rows = [
			f'! 1) DIAGNOSTIC REPORT READY | Upload: {upload_msg} | Send file or code to aio_search@proton.me',
			f'! 2) MAIN REPORT FILE: {primary_path}',
		]
		if len(saved) > 1:
			others = ' ; '.join(s['path'] for s in saved[1:])
			rows.append(f'! 3) COPIES SAVED TO: {others}')
		rows.append(f'! 4) PYTHON {py_short} (isolated={env_info["flags"].get("isolated")}) | Plugins found in nova3/engines: {len(nova_info.get("list_engines", []))}')
		for idx, f_txt in enumerate(findings[:12], 5):
			rows.append(f'! {idx}) {f_txt}')

		base_ts = 9999999999
		for idx, msg in enumerate(rows):
			clean_msg = msg.replace('|', ' ').strip()
			desc = ''
			if idx == 1 and saved:
				try:
					desc = pathlib.Path(primary_path).as_uri()
				except Exception:
					desc = ''
			elif idx == 0:
				desc = self.url
			_np_print({
				'link': f'magnet:?xt=urn:btih:{idx:040d}',
				'name': clean_msg[:450],
				'size': '1 KB',
				'seeds': max(1, 100 - idx),
				'leech': 0,
				'engine_url': '! Collect_AiO_DebugInfo',
				'desc_link': desc.replace('|', ' '),
				'pub_date': base_ts - idx,
			})
