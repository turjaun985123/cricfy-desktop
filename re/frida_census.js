'use strict';
/*
 * frida_census.js -- dynamic shape census (round 4, slice B). CI only.
 *
 * HARD BOUNDARY: counts, input/output LENGTHS, timing aggregates,
 * algorithm names, class/method names, library basenames and HTTP
 * status codes ONLY. This script never sends argument string values
 * (no URLs, hosts, keys, plaintext, preference keys/values, file
 * paths, SQL, headers or tokens), never reads key/plaintext bytes
 * (only .length of byte arrays), does no TLS interception, no
 * certificate-pinning defeat and no anti-tamper bypass. Every hook
 * calls the original implementation unchanged and returns its result
 * (or rethrows its exception) untouched.
 *
 * Aggregation happens in-process: a summary snapshot is sent every
 * 10 s and on rpc snapshot(); the host keeps the last/final one.
 * Hook install failures (absent/obfuscated classes) are recorded by
 * class/method name only -- error messages are never sent.
 *
 * Native side, honestly: libdatastore_profile.so is expected to use
 * dynamic JNI registration (JNI_OnLoad-only export shape from round
 * 3), so there are no Java_* exports to hook and the d/e/f native
 * methods have no resolvable symbols. What is censused instead:
 * System.loadLibrary / dlopen basenames, module presence + export
 * census (JNI_OnLoad / Java_* names only), JNI_OnLoad invocations
 * (attached from the dlopen onLeave, i.e. before ART calls it), and
 * RegisterNatives calls (attached via the standard JNIEnv vtable
 * slot 215, obtained through JavaVM GetEnv slot 6 inside
 * JNI_OnLoad; counts + nMethods only, method-name strings in the
 * JNINativeMethod array are deliberately NOT read). Once attached,
 * the RegisterNatives counter is process-global (ART-wide), not
 * per-library. Generic "Java native method invocation" cannot be
 * censused without knowing the declaring classes, so it is not
 * claimed.
 *
 * Requires the Java bridge: bundled with Frida <= 16 (the pinned
 * route); Frida 17 removed it from GumJS, so a raw 17 load of this
 * file reports java_bridge_unavailable instead of hooking.
 */

var START_MS = Date.now();
var SEND_INTERVAL_MS = 10000;
var MAX_LABELS_PER_GROUP = 200;

var census = {
  counters: {},       // name -> count
  labels: {},         // group -> {label -> count}
  lengths: {},        // name -> {count,total,min,max,buckets{}}
  durations_ms: {},   // name -> {count,total_ms,max_ms,buckets{}}
  hook_status: {},    // "Class.method" -> installed|class_absent|method_absent|failed
  native: {
    modules_seen: {},          // basename -> {size, jni_exports:[names]}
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

// Algorithm / transformation names are structure ("AES/GCM/NoPadding").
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

// Byte-array / char-array / String length without touching content.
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

// Extension of a path/name only (".json" shape), never the basename,
// except the known asset name 'dataf' reported as a boolean.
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

// Preference keys: length + shape + generic-word allowlist boolean.
// The raw key is never sent.
var GENERIC_KEY_WORDS = [
  'theme', 'language', 'locale', 'version', 'first', 'launch', 'user',
  'name', 'email', 'dark', 'mode', 'notification', 'quality', 'volume',
  'autoplay', 'subtitle', 'channel', 'favorite', 'history', 'cache',
  'update', 'config', 'settings', 'token', 'auth', 'login', 'premium',
  'ads', 'player', 'server', 'country', 'region', 'device', 'install'
];

function recordKeyShape(group, key) {
  if (key === null || key === undefined) {
    bumpLabel(group + '_key_shape', '(null)');
    return;
  }
  var s = String(key);
  recordLen(group + '_key_len', s.length);
  var lower = s.toLowerCase();
  var generic = false;
  for (var i = 0; i < GENERIC_KEY_WORDS.length; i++) {
    if (lower.indexOf(GENERIC_KEY_WORDS[i]) !== -1) { generic = true; break; }
  }
  bumpLabel(group + '_key_generic_word', generic ? 'yes' : 'no');
  var shape = /^[a-z][a-z0-9_]*$/.test(s) ? 'snake_lower' :
    /^[a-z][a-zA-Z0-9]*$/.test(s) ? 'camel' :
    /^[A-Z][A-Z0-9_]*$/.test(s) ? 'upper_snake' :
    s.indexOf('.') !== -1 ? 'dotted' :
    s.indexOf('-') !== -1 ? 'hyphenated' : 'other';
  bumpLabel(group + '_key_shape', shape);
  bumpLabel(group + '_key_has_digit', /\d/.test(s) ? 'yes' : 'no');
}

// Class-name census by package-prefix shape: allowlisted prefixes are
// named, everything else collapses to segment count + length bucket.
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

/* ---- generic hook installer --------------------------------------- */
/*
 * handler(self, args, callOriginal) must return callOriginal()'s
 * result. Counting helpers below wrap that pattern; exceptions from
 * the original are counted by exception class name and rethrown.
 * Census bookkeeping itself is failure-isolated: a bookkeeping bug
 * must never break the app call.
 */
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

// Count + optional before/after shape recorders + duration + errors.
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

// Effective input length for ([B), ([B,int), ([B,int,int) shapes.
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

/* ---- Java hooks ---------------------------------------------------- */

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
  hookMethod('javax.crypto.Cipher', 'getOutputSize', counted('cipher_get_output_size',
    function (self, args) {
      if (typeof args[0] === 'number') recordLen('cipher_output_size_input_len', args[0]);
    }));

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
  hookMethod('java.security.MessageDigest', 'reset', counted('messagedigest_reset'));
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
  ['getKey', 'setKeyEntry', 'getCertificate', 'containsAlias'].forEach(function (m) {
    hookMethod('java.security.KeyStore', m, counted('keystore_' + m.toLowerCase(),
      function (self, args) { recordKeyShape('keystore_alias', args[0]); }));
  });

  // Key/IV material: LENGTHS and algorithm names only, never bytes.
  hookMethod('javax.crypto.spec.SecretKeySpec', '$init',
    counted('secretkeyspec_init', function (self, args) {
      // ([B,String) or ([B,int,int,String)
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
      var inLen = typeof args[0] === 'string' || (args[0] && args[0].length !== undefined)
        ? valueLength(args[0]) : stringLength(args[0]);
      recordLen('base64_decode_input_len', inLen);
      recordLen('base64_decode_output_len', valueLength(result));
    }));
  hookMethod('android.util.Base64', 'encodeToString', counted('base64_encode_to_string',
    null, function (self, args, result) {
      recordLen('base64_encode_to_string_input_len', byteInputLength(args, 0));
      recordLen('base64_encode_to_string_output_len', stringLength(result));
    }));
}

function installNetworkHooks() {
  // URL strings are never read into the census: constructor arity only.
  hookMethod('java.net.URL', '$init', counted('url_construct'));
  hookMethod('java.net.URL', 'openConnection', counted('url_open_connection'));
  hookMethod('java.net.URL', 'openStream', counted('url_open_stream'));

  ['java.net.HttpURLConnection', 'javax.net.ssl.HttpsURLConnection',
   'java.net.URLConnection'].forEach(function (cls) {
    var short = cls.split('.').pop().toLowerCase();
    hookMethod(cls, 'connect', counted(short + '_connect'));
    hookMethod(cls, 'getInputStream', counted(short + '_get_input_stream'));
    hookMethod(cls, 'getOutputStream', counted(short + '_get_output_stream'));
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
          var m = String(args[0] || '').toUpperCase();
          bumpLabel(short + '_request_method',
            /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)$/.test(m) ? m : '(other)');
        }));
    }
  });

  hookMethod('java.net.Socket', 'connect', counted('socket_connect'));
  hookMethod('java.net.InetAddress', 'getByName', counted('inetaddress_get_by_name'));
  hookMethod('java.net.InetAddress', 'getAllByName', counted('inetaddress_get_all_by_name'));

  hookMethod('javax.net.ssl.SSLContext', 'getInstance', counted('sslcontext_get_instance',
    function (self, args) { bumpLabel('sslcontext_protocol', algoLabel(args[0])); }));
  hookMethod('javax.net.ssl.SSLContext', 'init', counted('sslcontext_init'));

  // OkHttp: present only if not obfuscated away; counts only. The
  // Request.Builder.url argument is never inspected.
  hookMethod('okhttp3.OkHttpClient$Builder', 'build', counted('okhttp_client_build'));
  hookMethod('okhttp3.OkHttpClient', 'newCall', counted('okhttp_new_call'));
  hookMethod('okhttp3.Request$Builder', 'url', counted('okhttp_request_url_set'));
  hookMethod('okhttp3.Request$Builder', 'build', counted('okhttp_request_build'));
  hookMethod('okhttp3.Request$Builder', 'method', counted('okhttp_request_method_set',
    function (self, args) {
      var m = String(args[0] || '').toUpperCase();
      bumpLabel('okhttp_request_method',
        /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)$/.test(m) ? m : '(other)');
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
  hookMethod('okhttp3.Interceptor$Chain', 'proceed', counted('okhttp_interceptor_proceed'));
}

function installMediaHooks() {
  hookMethod('android.media.MediaPlayer', 'setDataSource',
    counted('mediaplayer_set_data_source'));
  ['prepare', 'prepareAsync', 'start', 'pause', 'stop', 'release'].forEach(function (m) {
    hookMethod('android.media.MediaPlayer', m, counted('mediaplayer_' + m.toLowerCase()));
  });
  hookMethod('android.media.MediaExtractor', 'setDataSource',
    counted('mediaextractor_set_data_source'));

  // Media3 (and legacy ExoPlayer2) surface, if resolvable by name.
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
     'play', 'pause', 'stop', 'release', 'seekTo'].forEach(function (m) {
      hookMethod(cls, m, counted('exoplayer_' + m.toLowerCase()));
    });
  });
  hookMethod('androidx.media3.exoplayer.source.MediaSource$Factory',
    'createMediaSource', counted('media3_create_media_source'));
  hookMethod('androidx.media3.datasource.DefaultHttpDataSource',
    'open', counted('media3_http_datasource_open'));
  hookMethod('androidx.media3.datasource.DefaultDataSource',
    'open', counted('media3_default_datasource_open'));
}

function installStorageHooks() {
  var prefsImpl = 'android.app.SharedPreferencesImpl';
  ['getString', 'getInt', 'getLong', 'getFloat', 'getBoolean',
   'getStringSet', 'contains', 'edit'].forEach(function (m) {
    hookMethod(prefsImpl, m, counted('prefs_' + m.toLowerCase(),
      function (self, args) {
        if (m !== 'edit') recordKeyShape('prefs_get', args[0]);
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
        if (m.indexOf('put') === 0 || m === 'remove') {
          recordKeyShape('prefs_put', args[0]);
        }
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

  // Files: extension + lengths only, never path/basename (except the
  // known 'dataf' asset boolean, which is also checked for files).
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
      if (typeof result === 'number') recordLen('file_read_result_len', Math.max(result, 0));
    }));

  // Assets: name length + extension + isDataf boolean only. The
  // 'dataf' verdict is the is_dataf=yes count (name length 5).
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

  // SQLite: call counts only; SQL text is never inspected.
  ['openDatabase', 'openOrCreateDatabase', 'execSQL', 'rawQuery',
   'query', 'insert', 'update', 'delete'].forEach(function (m) {
    hookMethod('android.database.sqlite.SQLiteDatabase', m,
      counted('sqlite_' + m.toLowerCase()));
  });
}

function installClassLoadingHooks() {
  hookMethod('java.lang.ClassLoader', 'loadClass', counted('classloader_load_class',
    function (self, args) { recordClassShape('classloader_load_class_prefix', args[0]); }));
  hookMethod('java.lang.ClassLoader', 'defineClass', counted('classloader_define_class',
    function (self, args) {
      recordClassShape('classloader_define_class_prefix', args[0]);
      // ([B,int,int) / (String,[B,int,int) shapes: code length only.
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

/* ---- native census -------------------------------------------------- */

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
    // JavaVM vtable: GetEnv is slot 6 of JNIInvokeInterface.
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
    // JNIEnv vtable: RegisterNatives is slot 215 of JNINativeInterface.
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
        // args[0] is JavaVM*; counts only, nothing read from the app.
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
  // dlopen onLeave fires after mapping but before ART invokes
  // JNI_OnLoad, which is the window where attaching to it works.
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
              // Attach JNI_OnLoad only for the target library:
              // intercepting every system library's OnLoad would add
              // risk for no census value. Other libraries are still
              // censused by basename/module/export shape above.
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
  // Already-loaded target (attach mode rather than spawn): census it;
  // its JNI_OnLoad/RegisterNatives will already have run, which the
  // counters honestly show as zero.
  attachJniOnLoad(TARGET_MODULE);
}

/* ---- snapshot / lifecycle ------------------------------------------ */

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
  } else {
    Java.perform(function () {
      installCryptoHooks();
      installNetworkHooks();
      installMediaHooks();
      installStorageHooks();
      installClassLoadingHooks();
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
        hooks_failed: failed
      });
    });
  }
  send(snapshot(false));
  setInterval(function () { send(snapshot(false)); }, SEND_INTERVAL_MS);
}

main();
