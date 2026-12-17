'use strict';
/*
 * frida_census5.js -- dynamic shape census (round 5, slice A). CI only.
 *
 * Loaded by re/dynamic5.py AFTER a normal launch (attach-by-pid, never
 * spawn: round 4 spawn timed out at 21 s with anti-instrumentation vs
 * emulator friction undistinguished). Two attach windows are tried by
 * the host: after-splash (settle ~20 s) and immediate (pid just up).
 *
 * HARD BOUNDARY: counts, input/output LENGTHS, byte volumes, timing
 * aggregates, algorithm/class/method names, library basenames, HTTP
 * methods + status-code classes, file-access CATEGORIES, SQLite call
 * shape, player event shape, and SharedPreferences KEY NAMES ONLY
 * (shape-filtered; values never read into the census). This script
 * never sends argument string values beyond that list (no URLs,
 * hosts, keys, plaintext, preference values, file paths, SQL, headers
 * or tokens), never reads key/plaintext bytes (only .length), does no
 * TLS interception, no certificate-pinning defeat, no anti-tamper
 * bypass. Every hook calls the original implementation unchanged and
 * returns its result (or rethrows its exception) untouched.
 *
 * Aggregation happens in-process: a summary snapshot is sent every
 * 5 s and on rpc snapshot(); the host keeps the last/final one per
 * attach attempt. Hook install failures (absent/obfuscated classes)
 * are recorded by class/method name only -- error messages never sent.
 *
 * JNI verifier (d/e/f): the declaring Java class is DISCOVERED, not
 * assumed. Static rounds found app.cricfy.tv.utils.DataStoreBridge
 * declaring native d() -> byte[], e() -> int,
 * f(byte[], String, String, int) -> boolean in
 * libdatastore_profile.so (dynamic registration, JNI_OnLoad-only
 * export). This agent (1) tries that class name, (2) falls back to a
 * bounded enumerateLoadedClasses scan for a *DataStoreBridge suffix,
 * (3) enumerates declared methods via reflection and hooks every
 * declared method (native or wrapper, capped), recording call
 * counts, argument LENGTHS / int buckets and return SHAPE (byte[]
 * length, boolean value, int bucket -- never the int itself, never
 * bytes). If the class is not findable, the native module/export
 * census below is the evidence and the discovery record says so.
 * Attach mode caveat: verifier calls made during splash, before
 * attach, are not counted; the immediate-attach window exists to
 * narrow that gap, not close it.
 *
 * Native side: module presence + export census (JNI_OnLoad / Java_*
 * names only), dlopen basenames, JNI_OnLoad invocations for the
 * target library if it loads after attach, RegisterNatives counts
 * (vtable slot 215 via GetEnv slot 6; JNINativeMethod name strings
 * deliberately NOT read). In attach mode these have usually already
 * run; zero counters are honest, not a failure.
 *
 * Requires the Java bridge: bundled with Frida <= 16 (pinned
 * 16.7.19); Frida 17 removed it from GumJS, so a raw 17 load reports
 * java_bridge_unavailable instead of hooking.
 */

var START_MS = Date.now();
var SEND_INTERVAL_MS = 5000;
var MAX_LABELS_PER_GROUP = 200;
var MAX_VERIFIER_METHODS = 32;
var MAX_CLASS_SCAN = 20000;

var census = {
  counters: {},       // name -> count
  labels: {},         // group -> {label -> count}
  lengths: {},        // name -> {count,total,min,max,buckets{}}
  durations_ms: {},   // name -> {count,total_ms,max_ms,buckets{}}
  hook_status: {},    // "Class.method" -> installed|class_absent|method_absent|failed
  verifier: {
    discovery: 'not_attempted',  // direct|scan|not_found|failed
    declaring_class: null,       // class name only, when found
    classes_scanned: 0,
    declared_methods: [],        // {name, native, arity} shape only
    hooked_methods: []
  },
  native: {
    modules_seen: {},          // basename -> {size, export_count, jni_exports}
    jni_onload_attached: {},   // basename -> true
    register_natives_attached: false,
    register_natives_attach_status: 'not_attempted'
  }
};

function elapsedMs() { return Date.now() - START_MS; }

function bump(name, n) {
  census.counters[name] = (census.counters[name] || 0) + (n || 1);
}

function bumpLabel(group, label) {
  if (label === null || label === undefined) label = '(null)';
  label = String(label);
  var g = census.labels[group] || (census.labels[group] = {});
  if (!(label in g) && Object.keys(g).length >= MAX_LABELS_PER_GROUP) {
    label = '(label-cap-overflow)';
  }
  g[label] = (g[label] || 0) + 1;
}

function lenBucket(n) {
  if (n === 0) return '0';
  if (n < 16) return '1-15';
  if (n === 16) return '16';
  if (n < 32) return '17-31';
  if (n === 32) return '32';
  if (n < 64) return '33-63';
  if (n === 64) return '64';
  if (n < 128) return '65-127';
  if (n === 128) return '128';
  if (n < 256) return '129-255';
  if (n === 256) return '256';
  if (n < 1024) return '257-1023';
  if (n < 8192) return '1024-8191';
  if (n < 65536) return '8192-65535';
  if (n < 1048576) return '65536-1048575';
  return '>=1048576';
}

function intBucket(n) {
  if (typeof n !== 'number' || !isFinite(n)) return '(non-numeric)';
  if (n === 0) return '0';
  if (n < 0) return 'negative';
  if (n < 10) return '1-9';
  if (n < 100) return '10-99';
  if (n < 1000) return '100-999';
  if (n < 100000) return '1000-99999';
  return '>=100000';
}

function recordLen(name, n) {
  if (typeof n !== 'number' || !isFinite(n) || n < 0) return;
  n = Math.floor(n);
  var rec = census.lengths[name] ||
    (census.lengths[name] = { count: 0, total: 0, min: null, max: null, buckets: {} });
  rec.count += 1;
  rec.total += n;
  rec.min = rec.min === null ? n : Math.min(rec.min, n);
  rec.max = rec.max === null ? n : Math.max(rec.max, n);
  var b = lenBucket(n);
  rec.buckets[b] = (rec.buckets[b] || 0) + 1;
}

function recordDuration(name, ms) {
  if (typeof ms !== 'number' || !isFinite(ms) || ms < 0) return;
  var rec = census.durations_ms[name] ||
    (census.durations_ms[name] = { count: 0, total_ms: 0, max_ms: 0, buckets: {} });
  rec.count += 1;
  rec.total_ms += ms;
  rec.max_ms = Math.max(rec.max_ms, ms);
  var b = ms === 0 ? '0' : ms < 1 ? '<1' : ms < 5 ? '1-4' :
    ms < 20 ? '5-19' : ms < 100 ? '20-99' : ms < 500 ? '100-499' : '>=500';
  rec.buckets[b] = (rec.buckets[b] || 0) + 1;
}

/* ---- value-shape helpers: lengths/labels only, never the value ---- */

function algoLabel(value) {
  if (value === null || value === undefined) return '(null)';
  var s = String(value);
  if (/^[A-Za-z0-9][A-Za-z0-9\/_.\-+ ]{0,63}$/.test(s)) return s;
  return '(other-algo-len-' + s.length + ')';
}

function classLabel(value) {
  if (value === null || value === undefined) return '(null)';
  var s = String(value);
  if (/^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*(\[\])?$/.test(s) &&
      s.length <= 160) return s;
  return '(other-class-len-' + s.length + ')';
}

function objectClassName(obj) {
  if (obj === null || obj === undefined) return '(null)';
  try {
    if (obj.$className) return classLabel(obj.$className);
  } catch (e) { /* fall through */ }
  try {
    return classLabel(obj.getClass().getName());
  } catch (e) {
    return '(unknown-class)';
  }
}

function valueLength(value) {
  if (value === null || value === undefined) return null;
  try {
    if (typeof value.length === 'number') return value.length;
  } catch (e) { /* ignore */ }
  return null;
}

function stringLength(value) {
  if (value === null || value === undefined) return null;
  try { return String(value).length; } catch (e) { return null; }
}

function extensionLabel(name) {
  if (name === null || name === undefined) return '(null)';
  var s = String(name);
  var base = s.substring(s.lastIndexOf('/') + 1);
  var dot = base.lastIndexOf('.');
  if (dot <= 0 || dot === base.length - 1) return '(none)';
  var ext = base.substring(dot + 1).toLowerCase();
  if (/^[a-z0-9]{1,10}$/.test(ext)) return ext;
  return '(other-ext-len-' + ext.length + ')';
}

function isDataf(name) {
  if (name === null || name === undefined) return false;
  var s = String(name);
  return s === 'dataf' || s.substring(s.lastIndexOf('/') + 1) === 'dataf';
}

/*
 * File-access category from a path WITHOUT emitting the path.
 * App-private subtrees collapse to their well-known slot name; the
 * package segment itself is never emitted.
 */
function pathCategory(path) {
  if (path === null || path === undefined) return '(null)';
  var s = String(path);
  var m = s.match(/^\/data\/(?:data|user\/\d+)\/[^\/]+\/(files|cache|databases|shared_prefs|code_cache|no_backup|app_[^\/]+)/);
  if (m) return 'app-private/' + (m[1].indexOf('app_') === 0 ? 'app_*' : m[1]);
  if (/^\/data\/(?:data|user\/\d+)\//.test(s)) return 'app-private/other';
  if (s.indexOf('/sdcard') === 0 || s.indexOf('/storage/') === 0) return 'external-storage';
  if (s.indexOf('/system/') === 0) return 'system';
  if (s.indexOf('/data/local/tmp') === 0) return 'data-local-tmp';
  if (s.indexOf('/proc/') === 0) return 'proc';
  if (s.indexOf('/dev/') === 0) return 'dev';
  if (s.charAt(0) === '/') return 'absolute-other';
  return 'relative';
}

/*
 * SharedPreferences keys: the round-5 spec allows key NAMES (values
 * never). A name is emitted only when it is plainly an identifier
 * shape and not opaque/UUID/hex material; anything else collapses to
 * length + shape. The host redaction gate re-checks every label.
 */
function recordPrefsKey(key) {
  if (key === null || key === undefined) {
    bumpLabel('prefs_key_shape', '(null)');
    return;
  }
  var s = String(key);
  recordLen('prefs_key_len', s.length);
  var identifier = /^[A-Za-z][A-Za-z0-9_.\-]{0,63}$/.test(s);
  var opaque = /^[0-9a-fA-F]{16,}$/.test(s) ||
    /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(s) ||
    (s.length >= 24 && /\d/.test(s) && /[A-Z]/.test(s) && /[a-z]/.test(s));
  if (identifier && !opaque) {
    bumpLabel('prefs_key_names', s);
  } else {
    bumpLabel('prefs_key_shape', 'non-identifier-or-opaque');
  }
  var shape = /^[a-z][a-z0-9_]*$/.test(s) ? 'snake_lower' :
    /^[a-z][a-zA-Z0-9]*$/.test(s) ? 'camel' :
    /^[A-Z][A-Z0-9_]*$/.test(s) ? 'upper_snake' :
    s.indexOf('.') !== -1 ? 'dotted' :
    s.indexOf('-') !== -1 ? 'hyphenated' : 'other';
  bumpLabel('prefs_key_shape', shape);
}

/* KeyStore aliases stay shape-only (not prefs keys). */
function recordAliasShape(key) {
  if (key === null || key === undefined) {
    bumpLabel('keystore_alias_shape', '(null)');
    return;
  }
  var s = String(key);
  recordLen('keystore_alias_len', s.length);
  bumpLabel('keystore_alias_shape',
    /^[A-Za-z][A-Za-z0-9_.\-]{0,63}$/.test(s) ? 'identifier' : 'other');
}

var KNOWN_PREFIXES = [
  'app.cricfy.', 'java.', 'javax.', 'android.', 'androidx.',
  'com.google.', 'com.android.', 'okhttp3.', 'okio.', 'kotlin.',
  'kotlinx.', 'org.json.', 'org.apache.', 'retrofit2.', 'io.reactivex.',
  'com.facebook.', 'com.unity3d.', 'com.applovin.', 'com.mbridge.',
  'com.mintegral.', 'com.ironsource.', 'com.unity.', 'dalvik.', 'sun.',
  'libcore.', 'org.conscrypt.', 'com.squareup.', 'com.bumptech.',
  'dagger.', 'javax.inject.', 'org.jsoup.', 'com.google.android.exoplayer2.'
];

function recordClassShape(group, className) {
  if (className === null || className === undefined) {
    bumpLabel(group, '(null)');
    return;
  }
  var s = String(className);
  for (var i = 0; i < KNOWN_PREFIXES.length; i++) {
    if (s.indexOf(KNOWN_PREFIXES[i]) === 0) {
      bumpLabel(group, KNOWN_PREFIXES[i] + '*');
      return;
    }
  }
  var segments = s.split('.').length;
  bumpLabel(group, '(other-segments-' + segments + ')');
  recordLen(group + '_name_len', s.length);
}

function statusClass(code) {
  if (typeof code !== 'number') return '(non-numeric)';
  if (code >= 100 && code < 200) return '1xx';
  if (code >= 200 && code < 300) return '2xx';
  if (code >= 300 && code < 400) return '3xx';
  if (code >= 400 && code < 500) return '4xx';
  if (code >= 500 && code < 600) return '5xx';
  return 'other';
}

function httpMethodLabel(value) {
  var m = String(value || '').toUpperCase();
  return /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)$/.test(m) ? m : '(other)';
}

/* ---- generic hook installer --------------------------------------- */

function safe(fn) {
  try { fn(); } catch (e) { bump('census_bookkeeping_errors'); }
}

function hookMethod(className, methodName, handler) {
  var key = className + '.' + methodName;
  var clazz;
  try {
    clazz = Java.use(className);
  } catch (e) {
    census.hook_status[key] = 'class_absent';
    return false;
  }
  var method = clazz[methodName];
  if (!method || !method.overloads) {
    census.hook_status[key] = 'method_absent';
    return false;
  }
  var installed = 0;
  method.overloads.forEach(function (overload) {
    try {
      overload.implementation = function () {
        var self = this;
        var args = arguments;
        var callOriginal = function () {
          return overload.apply(self, args);
        };
        return handler(self, args, callOriginal);
      };
      installed += 1;
    } catch (e) {
      bump('hook_install_overload_failures');
    }
  });
  census.hook_status[key] = installed > 0 ? 'installed' : 'failed';
  if (installed > 0) {
    bumpLabel('hook_overload_counts', key + ':' + installed);
  }
  return installed > 0;
}

function counted(name, before, after) {
  return function (self, args, callOriginal) {
    bump(name);
    bumpLabel(name + '_arity', String(args.length));
    if (before) safe(function () { before(self, args); });
    var t0 = Date.now();
    var result;
    try {
      result = callOriginal();
    } catch (e) {
      recordDuration(name, Date.now() - t0);
      bump(name + '_exceptions');
      safe(function () {
        bumpLabel(name + '_exception_class',
          e && e.$className ? classLabel(e.$className) : '(js-or-unknown)');
      });
      throw e;
    }
    recordDuration(name, Date.now() - t0);
    if (after) safe(function () { after(self, args, result); });
    return result;
  };
}

function byteInputLength(args, index) {
  var arr = args[index || 0];
  var arrLen = valueLength(arr);
  if (arrLen === null) return null;
  if (args.length >= (index || 0) + 3 &&
      typeof args[(index || 0) + 1] === 'number' &&
      typeof args[(index || 0) + 2] === 'number') {
    return args[(index || 0) + 2];
  }
  return arrLen;
}

function recordByteIo(name, args, result) {
  var inLen = byteInputLength(args, 0);
  if (inLen !== null) recordLen(name + '_input_len', inLen);
  var outLen = valueLength(result);
  if (outLen !== null) recordLen(name + '_output_len', outLen);
  else if (typeof result === 'number') recordLen(name + '_output_len', result);
}

/* ---- crypto hooks --------------------------------------------------- */

function installCryptoHooks() {
  hookMethod('javax.crypto.Cipher', 'getInstance', counted('cipher_get_instance',
    function (self, args) { bumpLabel('cipher_algorithm', algoLabel(args[0])); }));
  hookMethod('javax.crypto.Cipher', 'init', counted('cipher_init',
    function (self, args) {
      if (typeof args[0] === 'number') {
        bumpLabel('cipher_init_mode', String(args[0])); // 1=enc 2=dec 3=wrap 4=unwrap
      }
      if (args.length > 1) bumpLabel('cipher_init_key_class', objectClassName(args[1]));
      if (args.length > 2) bumpLabel('cipher_init_params_class', objectClassName(args[2]));
      safe(function () {
        bumpLabel('cipher_init_algorithm', algoLabel(self.getAlgorithm()));
      });
    }));
  ['update', 'doFinal'].forEach(function (m) {
    hookMethod('javax.crypto.Cipher', m, counted('cipher_' + m.toLowerCase(),
      null, function (self, args, result) {
        recordByteIo('cipher_' + m.toLowerCase(), args, result);
      }));
  });

  hookMethod('java.security.MessageDigest', 'getInstance',
    counted('messagedigest_get_instance', function (self, args) {
      bumpLabel('messagedigest_algorithm', algoLabel(args[0]));
    }));
  ['update', 'digest'].forEach(function (m) {
    hookMethod('java.security.MessageDigest', m, counted('messagedigest_' + m,
      null, function (self, args, result) {
        recordByteIo('messagedigest_' + m, args, result);
      }));
  });
  hookMethod('java.security.MessageDigest', 'isEqual', counted('messagedigest_is_equal',
    function (self, args) {
      recordLen('messagedigest_is_equal_a_len', valueLength(args[0]));
      recordLen('messagedigest_is_equal_b_len', valueLength(args[1]));
    }));

  hookMethod('javax.crypto.Mac', 'getInstance', counted('mac_get_instance',
    function (self, args) { bumpLabel('mac_algorithm', algoLabel(args[0])); }));
  hookMethod('javax.crypto.Mac', 'init', counted('mac_init',
    function (self, args) {
      if (args.length > 0) bumpLabel('mac_init_key_class', objectClassName(args[0]));
    }));
  ['update', 'doFinal'].forEach(function (m) {
    hookMethod('javax.crypto.Mac', m, counted('mac_' + m.toLowerCase(),
      null, function (self, args, result) {
        recordByteIo('mac_' + m.toLowerCase(), args, result);
      }));
  });

  hookMethod('java.security.Signature', 'getInstance', counted('signature_get_instance',
    function (self, args) { bumpLabel('signature_algorithm', algoLabel(args[0])); }));
  ['initSign', 'initVerify', 'update', 'sign', 'verify'].forEach(function (m) {
    hookMethod('java.security.Signature', m, counted('signature_' + m.toLowerCase(),
      null, function (self, args, result) {
        if (m === 'update' || m === 'verify') {
          var inLen = byteInputLength(args, 0);
          if (inLen !== null) recordLen('signature_' + m.toLowerCase() + '_input_len', inLen);
        }
        if (m === 'sign') recordLen('signature_sign_output_len', valueLength(result));
        if (m === 'verify') bumpLabel('signature_verify_result', String(result === true));
      }));
  });

  hookMethod('java.security.KeyStore', 'getInstance', counted('keystore_get_instance',
    function (self, args) { bumpLabel('keystore_type', algoLabel(args[0])); }));
  hookMethod('java.security.KeyStore', 'load', counted('keystore_load',
    function (self, args) {
      bumpLabel('keystore_load_stream', args[0] ? 'present' : 'null');
      if (args.length > 1) recordLen('keystore_load_password_len', valueLength(args[1]));
    }));
  ['getKey', 'setKeyEntry', 'getCertificate', 'containsAlias', 'aliases'].forEach(function (m) {
    hookMethod('java.security.KeyStore', m, counted('keystore_' + m.toLowerCase(),
      function (self, args) {
        if (args.length > 0) recordAliasShape(args[0]);
      }));
  });

  hookMethod('java.security.KeyPairGenerator', 'getInstance',
    counted('keypairgenerator_get_instance', function (self, args) {
      bumpLabel('keypairgenerator_algorithm', algoLabel(args[0]));
    }));
  hookMethod('java.security.KeyFactory', 'getInstance',
    counted('keyfactory_get_instance', function (self, args) {
      bumpLabel('keyfactory_algorithm', algoLabel(args[0]));
    }));
  hookMethod('javax.crypto.SecretKeyFactory', 'getInstance',
    counted('secretkeyfactory_get_instance', function (self, args) {
      bumpLabel('secretkeyfactory_algorithm', algoLabel(args[0]));
    }));

  // Key/IV material: LENGTHS and algorithm names only, never bytes.
  hookMethod('javax.crypto.spec.SecretKeySpec', '$init',
    counted('secretkeyspec_init', function (self, args) {
      if (args.length === 2) {
        recordLen('secretkeyspec_key_len', valueLength(args[0]));
        bumpLabel('secretkeyspec_algorithm', algoLabel(args[1]));
      } else if (args.length === 4) {
        recordLen('secretkeyspec_key_len', args[2]);
        bumpLabel('secretkeyspec_algorithm', algoLabel(args[3]));
      }
    }));
  hookMethod('javax.crypto.spec.IvParameterSpec', '$init',
    counted('ivparameterspec_init', function (self, args) {
      if (args.length === 1) recordLen('iv_len', valueLength(args[0]));
      else if (args.length === 3) recordLen('iv_len', args[2]);
    }));
  hookMethod('javax.crypto.spec.GCMParameterSpec', '$init',
    counted('gcmparameterspec_init', function (self, args) {
      if (typeof args[0] === 'number') bumpLabel('gcm_tag_bits', String(args[0]));
      if (args.length > 1) recordLen('gcm_iv_len', valueLength(args[1]));
    }));
  hookMethod('javax.crypto.spec.PBEKeySpec', '$init',
    counted('pbekeyspec_init', function (self, args) {
      recordLen('pbekeyspec_password_len', valueLength(args[0]));
      if (args.length > 1) recordLen('pbekeyspec_salt_len', valueLength(args[1]));
      if (args.length > 2 && typeof args[2] === 'number') {
        bumpLabel('pbekeyspec_iteration_bucket', lenBucket(args[2]));
      }
      if (args.length > 3 && typeof args[3] === 'number') {
        bumpLabel('pbekeyspec_key_length_bits', String(args[3]));
      }
    }));
  hookMethod('javax.crypto.KeyGenerator', 'getInstance',
    counted('keygenerator_get_instance', function (self, args) {
      bumpLabel('keygenerator_algorithm', algoLabel(args[0]));
    }));
  hookMethod('javax.crypto.KeyGenerator', 'init', counted('keygenerator_init',
    function (self, args) {
      if (typeof args[0] === 'number') bumpLabel('keygenerator_keysize_bits', String(args[0]));
      else if (args.length > 0) bumpLabel('keygenerator_init_params_class', objectClassName(args[0]));
    }));
  hookMethod('javax.crypto.KeyGenerator', 'generateKey', counted('keygenerator_generate_key'));
  hookMethod('java.security.SecureRandom', 'nextBytes', counted('securerandom_next_bytes',
    function (self, args) { recordLen('securerandom_next_bytes_len', valueLength(args[0])); }));
  hookMethod('java.security.SecureRandom', 'setSeed', counted('securerandom_set_seed',
    function (self, args) {
      if (typeof args[0] !== 'number') recordLen('securerandom_seed_len', valueLength(args[0]));
      else bumpLabel('securerandom_seed_kind', 'long');
    }));

  hookMethod('android.util.Base64', 'encode', counted('base64_encode', null,
    function (self, args, result) { recordByteIo('base64_encode', args, result); }));
  hookMethod('android.util.Base64', 'decode', counted('base64_decode', null,
    function (self, args, result) {
      recordLen('base64_decode_input_len', valueLength(args[0]) !== null
        ? valueLength(args[0]) : stringLength(args[0]));
      recordLen('base64_decode_output_len', valueLength(result));
    }));
  hookMethod('android.util.Base64', 'encodeToString', counted('base64_encode_to_string',
    null, function (self, args, result) {
      recordLen('base64_encode_to_string_input_len', byteInputLength(args, 0));
      recordLen('base64_encode_to_string_output_len', stringLength(result));
    }));

  // Presence probes (hook_status records class_absent honestly):
  // EncryptedSharedPreferences / MasterKey shape if the app uses them.
  hookMethod('androidx.security.crypto.EncryptedSharedPreferences', 'create',
    counted('encrypted_prefs_create'));
  hookMethod('androidx.security.crypto.MasterKey$Builder', 'build',
    counted('masterkey_build'));
}

/* ---- network hooks -------------------------------------------------- */
/*
 * Counts, methods, status-code classes and byte VOLUMES only. Hosts,
 * URLs, headers and bodies are never read. Byte volume comes from
 * socket stream read/write lengths and OkHttp body lengths; stream
 * hooks count every socket in the process (ads/SDK included), which
 * the host report must state -- they are process shape, not proof of
 * app-backend traffic.
 */

function installNetworkHooks() {
  hookMethod('java.net.URL', '$init', counted('url_construct'));
  hookMethod('java.net.URL', 'openConnection', counted('url_open_connection'));
  hookMethod('java.net.URL', 'openStream', counted('url_open_stream'));

  ['java.net.HttpURLConnection', 'javax.net.ssl.HttpsURLConnection',
   'java.net.URLConnection'].forEach(function (cls) {
    var short = cls.split('.').pop().toLowerCase();
    hookMethod(cls, 'connect', counted(short + '_connect'));
    hookMethod(cls, 'getInputStream', counted(short + '_get_input_stream'));
    hookMethod(cls, 'getOutputStream', counted(short + '_get_output_stream'));
    hookMethod(cls, 'getContentLength', counted(short + '_get_content_length',
      null, function (self, args, result) {
        if (typeof result === 'number' && result >= 0) {
          recordLen(short + '_content_length', result);
        } else {
          bumpLabel(short + '_content_length_kind', 'unknown');
        }
      }));
    if (cls.indexOf('HttpURLConnection') !== -1) {
      hookMethod(cls, 'getResponseCode', counted(short + '_get_response_code',
        null, function (self, args, result) {
          if (typeof result === 'number') {
            bumpLabel(short + '_status_class', statusClass(result));
            bumpLabel(short + '_status_code', String(result));
          }
        }));
      hookMethod(cls, 'disconnect', counted(short + '_disconnect'));
      hookMethod(cls, 'setRequestMethod', counted(short + '_set_request_method',
        function (self, args) {
          bumpLabel(short + '_request_method', httpMethodLabel(args[0]));
        }));
      // Header NAME shape only (well-known names); values never read.
      hookMethod(cls, 'setRequestProperty', counted(short + '_set_request_property',
        function (self, args) {
          var name = String(args[0] || '');
          bumpLabel(short + '_request_header_name',
            /^(Accept|Accept-Encoding|Accept-Language|Authorization|Cache-Control|Connection|Content-Type|Cookie|Host|Origin|Range|Referer|User-Agent|X-[A-Za-z0-9-]{1,32})$/i.test(name)
              ? name : '(other-header)');
          if (args.length > 1) {
            recordLen(short + '_request_header_value_len', stringLength(args[1]));
          }
        }));
    }
  });

  hookMethod('java.net.Socket', 'connect', counted('socket_connect'));
  hookMethod('java.net.InetAddress', 'getByName', counted('inetaddress_get_by_name'));
  hookMethod('java.net.InetAddress', 'getAllByName', counted('inetaddress_get_all_by_name'));

  // Socket byte volumes (lengths only). Class names are libcore
  // internals; hook_status records absent if the image differs.
  hookMethod('java.net.SocketInputStream', 'read', counted('socket_read',
    null, function (self, args, result) {
      // read() returns a byte VALUE (0-255), not a length: 1 byte.
      var n = args.length === 0
        ? (typeof result === 'number' && result >= 0 ? 1 : 0)
        : (typeof result === 'number' && result > 0 ? result : 0);
      if (n > 0) {
        recordLen('socket_read_len', n);
        bump('socket_read_bytes_total', n);
      }
    }));
  hookMethod('java.net.SocketOutputStream', 'write', counted('socket_write',
    function (self, args) {
      var n = typeof args[0] === 'number' ? 1 : byteInputLength(args, 0);
      if (n !== null && n >= 0) {
        recordLen('socket_write_len', n);
        bump('socket_write_bytes_total', n);
      }
    }));

  hookMethod('javax.net.ssl.SSLContext', 'getInstance', counted('sslcontext_get_instance',
    function (self, args) { bumpLabel('sslcontext_protocol', algoLabel(args[0])); }));
  hookMethod('javax.net.ssl.SSLContext', 'init', counted('sslcontext_init'));
  hookMethod('javax.net.ssl.SSLSocketFactory', 'createSocket',
    counted('sslsocketfactory_create_socket'));

  // OkHttp: present only if not obfuscated away; counts only. The
  // Request.Builder.url argument is never inspected.
  hookMethod('okhttp3.OkHttpClient$Builder', 'build', counted('okhttp_client_build'));
  hookMethod('okhttp3.OkHttpClient', 'newCall', counted('okhttp_new_call'));
  hookMethod('okhttp3.Request$Builder', 'url', counted('okhttp_request_url_set'));
  hookMethod('okhttp3.Request$Builder', 'build', counted('okhttp_request_build'));
  hookMethod('okhttp3.Request$Builder', 'method', counted('okhttp_request_method_set',
    function (self, args) {
      bumpLabel('okhttp_request_method', httpMethodLabel(args[0]));
      if (args.length > 1) {
        bumpLabel('okhttp_request_body', args[1] ? 'present' : 'null');
      }
    }));
  hookMethod('okhttp3.internal.connection.RealCall', 'execute', counted('okhttp_call_execute'));
  hookMethod('okhttp3.internal.connection.RealCall', 'enqueue', counted('okhttp_call_enqueue'));
  hookMethod('okhttp3.Response', 'code', counted('okhttp_response_code',
    null, function (self, args, result) {
      if (typeof result === 'number') {
        bumpLabel('okhttp_status_class', statusClass(result));
        bumpLabel('okhttp_status_code', String(result));
      }
    }));
  hookMethod('okhttp3.ResponseBody', 'contentLength',
    counted('okhttp_response_body_content_length', null,
      function (self, args, result) {
        if (typeof result === 'number' && result >= 0) {
          recordLen('okhttp_response_body_len', result);
        }
      }));
  hookMethod('okhttp3.ResponseBody', 'bytes', counted('okhttp_response_body_bytes',
    null, function (self, args, result) {
      recordLen('okhttp_response_body_bytes_len', valueLength(result));
    }));
  hookMethod('okhttp3.ResponseBody', 'string', counted('okhttp_response_body_string',
    null, function (self, args, result) {
      recordLen('okhttp_response_body_string_len', stringLength(result));
    }));
  hookMethod('okhttp3.Interceptor$Chain', 'proceed', counted('okhttp_interceptor_proceed'));
  hookMethod('okhttp3.CertificatePinner$Builder', 'add',
    counted('okhttp_certificate_pinner_add')); // pattern arg never read

  // Cronet / WebView presence + load counts (arguments never read).
  hookMethod('org.chromium.net.CronetEngine$Builder', 'build',
    counted('cronet_engine_build'));
  hookMethod('android.webkit.WebView', 'loadUrl', counted('webview_load_url'));
  hookMethod('android.webkit.WebView', 'loadData', counted('webview_load_data'));
  hookMethod('android.webkit.WebView', 'loadDataWithBaseURL',
    counted('webview_load_data_with_base_url'));
  hookMethod('android.webkit.WebView', 'setWebViewClient',
    counted('webview_set_client'));
  hookMethod('android.webkit.WebView', 'addJavascriptInterface',
    counted('webview_add_js_interface'));
}

/* ---- player / Media3 event shape ------------------------------------ */
/*
 * No stream is played by the host (no catalogue clicks), so these
 * counters mostly prove surface presence / preload shape. Listener
 * interfaces are not hooked (anonymous implementations would
 * undercount); registration + state-query shape is censused instead.
 */

function installMediaHooks() {
  hookMethod('android.media.MediaPlayer', 'setDataSource',
    counted('mediaplayer_set_data_source'));
  ['prepare', 'prepareAsync', 'start', 'pause', 'stop', 'release',
   'setOnPreparedListener', 'setOnErrorListener', 'setOnInfoListener',
   'setOnCompletionListener', 'isPlaying'].forEach(function (m) {
    hookMethod('android.media.MediaPlayer', m, counted('mediaplayer_' + m.toLowerCase()));
  });
  hookMethod('android.media.MediaExtractor', 'setDataSource',
    counted('mediaextractor_set_data_source'));

  var exoBuilders = [
    'androidx.media3.exoplayer.ExoPlayer$Builder',
    'com.google.android.exoplayer2.ExoPlayer$Builder',
    'com.google.android.exoplayer2.SimpleExoPlayer$Builder'
  ];
  exoBuilders.forEach(function (cls) {
    hookMethod(cls, 'build', counted('exoplayer_builder_build'));
  });
  var exoPlayers = [
    'androidx.media3.exoplayer.ExoPlayerImpl',
    'androidx.media3.common.Player',
    'com.google.android.exoplayer2.SimpleExoPlayer',
    'com.google.android.exoplayer2.ExoPlayer'
  ];
  exoPlayers.forEach(function (cls) {
    ['setMediaItem', 'setMediaItems', 'setMediaSource', 'prepare',
     'play', 'pause', 'stop', 'release', 'seekTo', 'addListener',
     'setPlayWhenReady'].forEach(function (m) {
      hookMethod(cls, m, counted('exoplayer_' + m.toLowerCase()));
    });
    hookMethod(cls, 'getPlaybackState', counted('exoplayer_get_playback_state',
      null, function (self, args, result) {
        if (typeof result === 'number') {
          bumpLabel('exoplayer_playback_state', String(result)); // 1 idle 2 buffering 3 ready 4 ended
        }
      }));
    hookMethod(cls, 'getPlayerError', counted('exoplayer_get_player_error',
      null, function (self, args, result) {
        bumpLabel('exoplayer_player_error_present', result ? 'yes' : 'no');
      }));
  });
  hookMethod('androidx.media3.exoplayer.source.MediaSource$Factory',
    'createMediaSource', counted('media3_create_media_source'));
  hookMethod('androidx.media3.datasource.DefaultHttpDataSource',
    'open', counted('media3_http_datasource_open'));
  hookMethod('androidx.media3.datasource.DefaultHttpDataSource$Factory',
    'createDataSource', counted('media3_http_datasource_factory_create'));
  hookMethod('androidx.media3.datasource.DefaultDataSource',
    'open', counted('media3_default_datasource_open'));
  hookMethod('androidx.media3.exoplayer.hls.HlsMediaSource$Factory',
    'createMediaSource', counted('media3_hls_create_media_source'));
  hookMethod('androidx.media3.exoplayer.dash.DashMediaSource$Factory',
    'createMediaSource', counted('media3_dash_create_media_source'));
}

/* ---- storage shape: prefs / files / assets / SQLite ----------------- */

function installStorageHooks() {
  var prefsImpl = 'android.app.SharedPreferencesImpl';
  ['getString', 'getInt', 'getLong', 'getFloat', 'getBoolean',
   'getStringSet', 'contains', 'edit', 'getAll'].forEach(function (m) {
    hookMethod(prefsImpl, m, counted('prefs_' + m.toLowerCase(),
      function (self, args) {
        if (m !== 'edit' && m !== 'getAll') recordPrefsKey(args[0]);
      },
      function (self, args, result) {
        if (m === 'getString') recordLen('prefs_get_string_result_len', stringLength(result));
        if (m === 'contains') bumpLabel('prefs_contains_result', String(result === true));
      }));
  });
  var editorImpl = 'android.app.SharedPreferencesImpl$EditorImpl';
  ['putString', 'putInt', 'putLong', 'putFloat', 'putBoolean',
   'putStringSet', 'remove', 'clear', 'commit', 'apply'].forEach(function (m) {
    hookMethod(editorImpl, m, counted('prefs_editor_' + m.toLowerCase(),
      function (self, args) {
        if (m.indexOf('put') === 0 || m === 'remove') recordPrefsKey(args[0]);
        if (m === 'putString') recordLen('prefs_put_string_value_len', stringLength(args[1]));
      },
      function (self, args, result) {
        if (m === 'commit') bumpLabel('prefs_commit_result', String(result === true));
      }));
  });
  hookMethod('android.content.ContextWrapper', 'getSharedPreferences',
    counted('context_get_shared_preferences', function (self, args) {
      recordLen('prefs_name_len', stringLength(args[0]));
      if (typeof args[1] === 'number') bumpLabel('prefs_mode', String(args[1]));
    }));

  function fileArgShape(group, arg) {
    if (arg === null || arg === undefined) {
      bumpLabel(group + '_arg_kind', 'null');
      return;
    }
    var path = null;
    try {
      if (typeof arg === 'string') path = arg;
      else if (arg.getPath) path = String(arg.getPath());
    } catch (e) { path = null; }
    if (path === null) {
      bumpLabel(group + '_arg_kind', objectClassName(arg));
      return;
    }
    bumpLabel(group + '_category', pathCategory(path));
    bumpLabel(group + '_extension', extensionLabel(path));
    bumpLabel(group + '_is_dataf', isDataf(path) ? 'yes' : 'no');
    recordLen(group + '_path_len', path.length);
  }
  hookMethod('java.io.FileOutputStream', '$init', counted('file_output_stream_open',
    function (self, args) { fileArgShape('file_output_stream', args[0]); }));
  hookMethod('java.io.FileInputStream', '$init', counted('file_input_stream_open',
    function (self, args) { fileArgShape('file_input_stream', args[0]); }));
  hookMethod('java.io.RandomAccessFile', '$init', counted('random_access_file_open',
    function (self, args) { fileArgShape('random_access_file', args[0]); }));
  hookMethod('java.io.FileOutputStream', 'write', counted('file_output_stream_write',
    function (self, args) {
      if (typeof args[0] === 'number') recordLen('file_write_len', 1);
      else recordLen('file_write_len', byteInputLength(args, 0));
    }));
  hookMethod('java.io.FileInputStream', 'read', counted('file_input_stream_read',
    null, function (self, args, result) {
      // read() returns a byte value; read([B...) returns a length.
      if (typeof result === 'number') {
        recordLen('file_read_result_len',
          args.length === 0 ? (result >= 0 ? 1 : 0) : Math.max(result, 0));
      }
    }));
  hookMethod('java.io.File', 'delete', counted('file_delete',
    function (self, args) {
      safe(function () {
        bumpLabel('file_delete_category', pathCategory(String(self.getPath())));
      });
    }));
  hookMethod('android.content.ContextWrapper', 'openFileInput',
    counted('context_open_file_input', function (self, args) {
      bumpLabel('context_open_file_input_extension', extensionLabel(args[0]));
      recordLen('context_open_file_input_name_len', stringLength(args[0]));
    }));
  hookMethod('android.content.ContextWrapper', 'openFileOutput',
    counted('context_open_file_output', function (self, args) {
      bumpLabel('context_open_file_output_extension', extensionLabel(args[0]));
      recordLen('context_open_file_output_name_len', stringLength(args[0]));
    }));

  ['open', 'openFd'].forEach(function (m) {
    hookMethod('android.content.res.AssetManager', m, counted('asset_' + m.toLowerCase(),
      function (self, args) {
        recordLen('asset_name_len', stringLength(args[0]));
        bumpLabel('asset_extension', extensionLabel(args[0]));
        bumpLabel('asset_is_dataf', isDataf(args[0]) ? 'yes' : 'no');
        bumpLabel('asset_name_len_is_5',
          stringLength(args[0]) === 5 ? 'yes' : 'no');
      }));
  });
  hookMethod('android.content.res.AssetManager', 'list', counted('asset_list',
    function (self, args) { recordLen('asset_list_path_len', stringLength(args[0])); },
    function (self, args, result) { recordLen('asset_list_result_count', valueLength(result)); }));

  // SQLite: call counts + open category only; SQL/table names never read.
  ['openDatabase', 'openOrCreateDatabase'].forEach(function (m) {
    hookMethod('android.database.sqlite.SQLiteDatabase', m,
      counted('sqlite_' + m.toLowerCase(), function (self, args) {
        bumpLabel('sqlite_open_category', pathCategory(args[0]));
        bumpLabel('sqlite_open_extension', extensionLabel(args[0]));
      }));
  });
  ['execSQL', 'rawQuery', 'query', 'insert', 'update', 'delete',
   'beginTransaction', 'setTransactionSuccessful', 'endTransaction',
   'close'].forEach(function (m) {
    hookMethod('android.database.sqlite.SQLiteDatabase', m,
      counted('sqlite_' + m.toLowerCase()));
  });
  ['getReadableDatabase', 'getWritableDatabase'].forEach(function (m) {
    hookMethod('android.database.sqlite.SQLiteOpenHelper', m,
      counted('sqlite_helper_' + m.toLowerCase()));
  });
  hookMethod('android.content.ContextWrapper', 'openOrCreateDatabase',
    counted('context_open_or_create_database', function (self, args) {
      bumpLabel('context_database_extension', extensionLabel(args[0]));
      recordLen('context_database_name_len', stringLength(args[0]));
    }));
}

/* ---- class loading / library loading -------------------------------- */

function installClassLoadingHooks() {
  hookMethod('java.lang.ClassLoader', 'loadClass', counted('classloader_load_class',
    function (self, args) { recordClassShape('classloader_load_class_prefix', args[0]); }));
  hookMethod('java.lang.ClassLoader', 'defineClass', counted('classloader_define_class',
    function (self, args) {
      recordClassShape('classloader_define_class_prefix', args[0]);
      for (var i = 0; i < args.length; i++) {
        var len = valueLength(args[i]);
        if (len !== null && len > 0) { recordLen('define_class_code_len', len); break; }
      }
    }));
  hookMethod('java.lang.Class', 'forName', counted('class_for_name',
    function (self, args) { recordClassShape('class_for_name_prefix', args[0]); }));

  function libraryLabel(name) {
    if (name === null || name === undefined) return '(null)';
    var s = String(name);
    var base = s.substring(s.lastIndexOf('/') + 1);
    if (/^lib[A-Za-z0-9_.\-]+\.so(\.\d+)*$/.test(base)) return base;
    if (/^[A-Za-z0-9_.\-]{1,64}$/.test(base)) return base;
    return '(other-lib-len-' + base.length + ')';
  }
  hookMethod('java.lang.System', 'loadLibrary', counted('system_load_library',
    function (self, args) { bumpLabel('load_library_name', libraryLabel(args[0])); }));
  hookMethod('java.lang.System', 'load', counted('system_load',
    function (self, args) { bumpLabel('system_load_name', libraryLabel(args[0])); }));
  hookMethod('java.lang.Runtime', 'loadLibrary', counted('runtime_load_library',
    function (self, args) { bumpLabel('load_library_name', libraryLabel(args[0])); }));
  hookMethod('java.lang.Runtime', 'exec', counted('runtime_exec'));
  hookMethod('java.lang.ProcessBuilder', 'start', counted('process_builder_start'));
}

/* ---- JNI verifier discovery + hooks --------------------------------- */
/*
 * Declared-method census + per-method shape hooks on the bridge class.
 * Argument shape: byte[]/char[]/String lengths, int buckets, other
 * objects by class name. Return shape: null, byte[]/String length,
 * boolean value, int bucket, other by class name. Values themselves
 * (seed bytes, magic int, cert digest, package/version strings) are
 * never sent.
 */

function argShape(group, index, value) {
  var prefix = group + '_arg' + index;
  if (value === null || value === undefined) {
    bumpLabel(prefix + '_kind', 'null');
    return;
  }
  if (typeof value === 'number') {
    bumpLabel(prefix + '_int_bucket', intBucket(value));
    return;
  }
  if (typeof value === 'boolean') {
    bumpLabel(prefix + '_kind', 'boolean');
    return;
  }
  var len = valueLength(value);
  if (len !== null) {
    recordLen(prefix + '_len', len);
    bumpLabel(prefix + '_kind', 'array-or-string');
    return;
  }
  var slen = stringLength(value);
  if (slen !== null && objectClassName(value) === 'java.lang.String') {
    recordLen(prefix + '_len', slen);
    bumpLabel(prefix + '_kind', 'string');
    return;
  }
  bumpLabel(prefix + '_kind', objectClassName(value));
}

function returnShape(group, result) {
  if (result === null || result === undefined) {
    bumpLabel(group + '_return_kind', 'null-or-void');
    return;
  }
  if (typeof result === 'boolean') {
    bumpLabel(group + '_return_bool', String(result === true));
    return;
  }
  if (typeof result === 'number') {
    bumpLabel(group + '_return_int_bucket', intBucket(result));
    return;
  }
  var len = valueLength(result);
  if (len !== null) {
    recordLen(group + '_return_len', len);
    bumpLabel(group + '_return_kind', 'array-or-string');
    return;
  }
  if (objectClassName(result) === 'java.lang.String') {
    recordLen(group + '_return_len', stringLength(result));
    bumpLabel(group + '_return_kind', 'string');
    return;
  }
  bumpLabel(group + '_return_kind', objectClassName(result));
}

function returnTypeLabel(name) {
  var s = String(name || '');
  var primitives = {
    'V': 'void', 'Z': 'boolean', 'B': 'byte', 'C': 'char', 'S': 'short',
    'I': 'int', 'J': 'long', 'F': 'float', 'D': 'double',
    '[B': 'byte[]', '[C': 'char[]', '[I': 'int[]', '[J': 'long[]',
    'java.lang.String': 'java.lang.String',
    'java.lang.Object': 'java.lang.Object'
  };
  if (primitives[s]) return primitives[s];
  return classLabel(s);
}

function installVerifierHooks() {
  var candidates = ['app.cricfy.tv.utils.DataStoreBridge'];
  var foundName = null;
  var clazz = null;
  for (var i = 0; i < candidates.length; i++) {
    try {
      clazz = Java.use(candidates[i]);
      foundName = candidates[i];
      census.verifier.discovery = 'direct';
      break;
    } catch (e) { clazz = null; }
  }
  if (!clazz) {
    // Bounded scan for a renamed/moved bridge class.
    try {
      var scanned = 0;
      var matches = [];
      Java.enumerateLoadedClasses({
        onMatch: function (name) {
          scanned += 1;
          if (scanned > MAX_CLASS_SCAN) return;
          if (/(^|\.)DataStoreBridge$/.test(name) && matches.length < 8) {
            matches.push(name);
          }
        },
        onComplete: function () {}
      });
      census.verifier.classes_scanned = scanned;
      if (matches.length > 0) {
        foundName = matches[0];
        clazz = Java.use(foundName);
        census.verifier.discovery = 'scan';
        bumpLabel('verifier_scan_matches', String(matches.length));
      } else {
        census.verifier.discovery = 'not_found';
      }
    } catch (e) {
      census.verifier.discovery = 'failed';
      bump('verifier_discovery_failures');
    }
  }
  if (!clazz || !foundName) {
    census.hook_status['verifier.declaring_class'] =
      census.verifier.discovery === 'not_found' ? 'class_absent' : 'failed';
    return;
  }
  census.verifier.declaring_class = classLabel(foundName);

  // Declared-method census via reflection (names + native flag +
  // arity only; signatures are code structure).
  var declared = [];
  try {
    var methods = clazz.class.getDeclaredMethods();
    for (var j = 0; j < methods.length && j < MAX_VERIFIER_METHODS; j++) {
      var m = methods[j];
      var name = String(m.getName());
      if (!/^[A-Za-z_$][A-Za-z0-9_$]{0,63}$/.test(name)) continue;
      var modifiers = m.getModifiers();
      declared.push({
        name: name,
        native: (modifiers & 0x0100) !== 0,  // Modifier.NATIVE
        static: (modifiers & 0x0008) !== 0,  // Modifier.STATIC
        arity: m.getParameterTypes().length,
        return_type: returnTypeLabel(String(m.getReturnType().getName()))
      });
    }
  } catch (e) {
    bump('verifier_declared_methods_failures');
  }
  census.verifier.declared_methods = declared;

  // Hook each declared method once (all overloads via hookMethod).
  var seen = {};
  declared.forEach(function (decl) {
    if (seen[decl.name]) return;
    seen[decl.name] = true;
    var group = 'verifier_' + decl.name;
    var ok = hookMethod(foundName, decl.name, counted(group,
      function (self, args) {
        for (var k = 0; k < args.length && k < 8; k++) {
          argShape(group, k, args[k]);
        }
      },
      function (self, args, result) { returnShape(group, result); }));
    if (ok) census.verifier.hooked_methods.push(decl.name);
  });
  if (declared.length === 0) {
    // Reflection failed but class resolved: try the static-round
    // names directly so the attempt is still censused.
    ['d', 'e', 'f'].forEach(function (name) {
      var group = 'verifier_' + name;
      var ok = hookMethod(foundName, name, counted(group,
        function (self, args) {
          for (var k = 0; k < args.length && k < 8; k++) {
            argShape(group, k, args[k]);
          }
        },
        function (self, args, result) { returnShape(group, result); }));
      if (ok) census.verifier.hooked_methods.push(name);
    });
  }
}

/* ---- native module/export census ------------------------------------ */

var TARGET_MODULE = 'libdatastore_profile.so';

function censusModules() {
  safe(function () {
    Process.enumerateModules().forEach(function (mod) {
      if (!/\.so(\.\d+)*$/.test(mod.name)) return;
      if (census.native.modules_seen[mod.name]) return;
      var jniExports = [];
      var exportCount = 0;
      try {
        var exports = mod.enumerateExports();
        exportCount = exports.length;
        exports.forEach(function (exp) {
          if (exp.name === 'JNI_OnLoad' || exp.name === 'JNI_OnUnload' ||
              exp.name.indexOf('Java_') === 0) {
            jniExports.push(exp.name);
          }
        });
      } catch (e) { exportCount = -1; }
      census.native.modules_seen[mod.name] = {
        size: mod.size,
        export_count: exportCount,
        jni_exports: jniExports.slice(0, 64),
        first_seen_elapsed_ms: elapsedMs()
      };
      bumpLabel('native_module_first_seen', mod.name);
      if (mod.name === TARGET_MODULE) bump('target_module_seen');
    });
  });
}

function attachRegisterNatives(javaVmPtr) {
  if (census.native.register_natives_attached) return;
  try {
    var vmVtable = javaVmPtr.readPointer();
    var getEnvPtr = vmVtable.add(6 * Process.pointerSize).readPointer();
    var getEnv = new NativeFunction(getEnvPtr, 'int',
      ['pointer', 'pointer', 'int']);
    var envOut = Memory.alloc(Process.pointerSize);
    var rc = getEnv(javaVmPtr, envOut, 0x00010006); // JNI_VERSION_1_6
    if (rc !== 0) {
      census.native.register_natives_attach_status = 'getenv_rc_' + rc;
      return;
    }
    var env = envOut.readPointer();
    var envVtable = env.readPointer();
    var registerPtr = envVtable.add(215 * Process.pointerSize).readPointer();
    Interceptor.attach(registerPtr, {
      onEnter: function (args) {
        bump('register_natives_calls');
        safe(function () {
          var n = args[3].toInt32();
          if (n > 0 && n < 10000) {
            bump('register_natives_methods_total', n);
            recordLen('register_natives_batch_size', n);
          }
        });
        // JNINativeMethod name/signature strings are NOT read.
      },
      onLeave: function (retval) {
        bumpLabel('register_natives_result',
          retval.toInt32() === 0 ? 'ok' : 'error');
      }
    });
    census.native.register_natives_attached = true;
    census.native.register_natives_attach_status = 'attached';
  } catch (e) {
    census.native.register_natives_attach_status = 'failed';
    bump('register_natives_attach_failures');
  }
}

function attachJniOnLoad(moduleName) {
  if (census.native.jni_onload_attached[moduleName]) return;
  var addr = null;
  try {
    addr = Module.findExportByName(moduleName, 'JNI_OnLoad');
  } catch (e) { addr = null; }
  if (!addr) return;
  try {
    Interceptor.attach(addr, {
      onEnter: function (args) {
        bump('jni_onload_calls');
        bumpLabel('jni_onload_module', moduleName);
        attachRegisterNatives(args[0]);
      },
      onLeave: function (retval) {
        bumpLabel('jni_onload_result',
          retval.isNull() ? 'null' : 'version-returned');
      }
    });
    census.native.jni_onload_attached[moduleName] = true;
    bumpLabel('jni_onload_attached_module', moduleName);
  } catch (e) {
    bump('jni_onload_attach_failures');
  }
}

function installNativeHooks() {
  censusModules();
  ['android_dlopen_ext', 'dlopen'].forEach(function (symbol) {
    var addr = null;
    try { addr = Module.findExportByName(null, symbol); } catch (e) { addr = null; }
    if (!addr) {
      census.hook_status['native.' + symbol] = 'symbol_absent';
      return;
    }
    try {
      Interceptor.attach(addr, {
        onEnter: function (args) {
          this.base = null;
          safe(function () {
            if (args[0].isNull()) return;
            var path = args[0].readUtf8String();
            if (!path) return;
            var base = path.substring(path.lastIndexOf('/') + 1);
            if (/^lib[A-Za-z0-9_.\-]+\.so(\.\d+)*$/.test(base)) {
              this.base = base;
            }
          }.bind(this));
        },
        onLeave: function (retval) {
          bump('dlopen_calls');
          if (this.base) {
            bumpLabel('dlopen_library', this.base);
            bumpLabel('dlopen_result', retval.isNull() ? 'failed' : 'ok');
            if (!retval.isNull()) {
              if (this.base === TARGET_MODULE) attachJniOnLoad(this.base);
              censusModules();
            }
          }
        }
      });
      census.hook_status['native.' + symbol] = 'installed';
    } catch (e) {
      census.hook_status['native.' + symbol] = 'failed';
    }
  });
  // Attach mode: target usually already loaded and JNI_OnLoad already
  // ran; attaching now only catches a later reload. Module/export
  // census above is the evidence either way.
  attachJniOnLoad(TARGET_MODULE);
}

/* ---- snapshot / lifecycle ------------------------------------------- */

function snapshot(final) {
  censusModules();
  return {
    type: 'census',
    final: !!final,
    elapsed_ms: elapsedMs(),
    census: census
  };
}

rpc.exports = {
  snapshot: function () { return snapshot(true); },
  ping: function () { return elapsedMs(); }
};

function main() {
  installNativeHooks();
  if (typeof Java === 'undefined' || !Java.available) {
    census.hook_status['java_bridge'] = 'unavailable';
    send({
      type: 'status',
      status: 'java_bridge_unavailable',
      elapsed_ms: elapsedMs(),
      note: 'Java bridge missing (Frida 17 raw load?) or no VM yet; ' +
            'native census only'
    });
    send(snapshot(false));
  } else {
    Java.perform(function () {
      installCryptoHooks();
      installNetworkHooks();
      installMediaHooks();
      installStorageHooks();
      installClassLoadingHooks();
      installVerifierHooks();
      var installed = 0, absent = 0, failed = 0;
      Object.keys(census.hook_status).forEach(function (k) {
        var v = census.hook_status[k];
        if (v === 'installed') installed += 1;
        else if (v === 'failed') failed += 1;
        else absent += 1;
      });
      send({
        type: 'status',
        status: 'hooks_installed',
        elapsed_ms: elapsedMs(),
        hooks_installed: installed,
        hooks_absent: absent,
        hooks_failed: failed,
        verifier_discovery: census.verifier.discovery,
        verifier_hooked_methods: census.verifier.hooked_methods
      });
      send(snapshot(false));
    });
  }
  setInterval(function () { send(snapshot(false)); }, SEND_INTERVAL_MS);
}

main();
