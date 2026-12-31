/// Cross-platform HTTP transport and cookie/header extraction helpers.
library;

import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'error.dart';
import 'types.dart';

/// Default hosted AnonSession API base URL (`https://api.anonsession.com`).
const String defaultAnonSessionBaseUrl = 'https://api.anonsession.com';

/// Default finite per-request timeout applied to SDK HTTP calls.
const Duration defaultHttpTimeout = Duration(seconds: 30);

/// Kind of `as_refresh` cookie update parsed from `Set-Cookie` headers.
enum RefreshCookieUpdateKind {
  /// No `as_refresh` `Set-Cookie` header was present in the response.
  unchanged,

  /// Server set `as_refresh` to a non-empty cookie value.
  set,

  /// Server cleared or expired `as_refresh`.
  cleared,
}

/// Parsed `as_refresh` cookie update extracted from HTTP `Set-Cookie` headers.
final class RefreshCookieUpdate {
  /// Update classification (`unchanged`, `set`, or `cleared`).
  final RefreshCookieUpdateKind kind;

  /// Non-empty cookie value when [kind] is [RefreshCookieUpdateKind.set],
  /// otherwise `null`.
  final String? value;

  /// Creates an unchanged [RefreshCookieUpdate].
  const RefreshCookieUpdate.unchanged()
      : kind = RefreshCookieUpdateKind.unchanged,
        value = null;

  /// Creates a [RefreshCookieUpdate] setting `as_refresh` to [value].
  const RefreshCookieUpdate.set(String this.value)
      : kind = RefreshCookieUpdateKind.set;

  /// Creates a [RefreshCookieUpdate] clearing `as_refresh`.
  const RefreshCookieUpdate.cleared()
      : kind = RefreshCookieUpdateKind.cleared,
        value = null;
}

/// Parsed JSON HTTP response paired with response metadata headers.
final class HttpJsonResponse {
  /// HTTP status code returned by the server.
  final int statusCode;

  /// Decoded JSON response payload, or `null` for empty responses.
  final Object? data;

  /// Lowercase-keyed HTTP response headers.
  final Map<String, String> headers;

  /// Individual `Set-Cookie` header values returned by the server.
  final List<String> setCookieHeaders;

  /// Parsed `as_refresh` cookie update extracted from [setCookieHeaders]
  /// (ignoring all other cookies).
  final RefreshCookieUpdate refreshCookieUpdate;

  /// Creates an [HttpJsonResponse].
  const HttpJsonResponse({
    required this.statusCode,
    required this.data,
    required this.headers,
    required this.setCookieHeaders,
    this.refreshCookieUpdate = const RefreshCookieUpdate.unchanged(),
  });

  /// Returns the decoded response payload as a [JsonObject], throwing
  /// [AnonSessionException] if the body is not a JSON object.
  JsonObject requireObject() {
    final value = data;
    if (value is Map<String, Object?>) {
      return value;
    }
    throw const AnonSessionException(
      502,
      'invalid_response',
      'Expected JSON object response from AnonSession API',
    );
  }

  /// Returns the first `Set-Cookie` header value, or `null` when absent.
  String? get setCookie => setCookieHeaders.isNotEmpty
      ? setCookieHeaders.first
      : headers['set-cookie'];

  /// Returns the non-empty `as_refresh` cookie value parsed from
  /// [setCookieHeaders], or `null` when absent or cleared.
  String? get refreshCookie =>
      refreshCookieUpdate.kind == RefreshCookieUpdateKind.set
          ? refreshCookieUpdate.value
          : null;
}

/// Authenticated HTTP client used internally by `AnonSessionClient` and
/// `AnonSessionServer`.
///
/// Never persists response `Set-Cookie` headers directly during [requestJson];
/// callers inspect [HttpJsonResponse.refreshCookieUpdate] and commit cookie
/// state only after generation and lifecycle checks succeed.
final class AnonHttpClient {
  /// Normalized AnonSession API base URL without a trailing slash.
  final String baseUrl;

  /// Publishable (`pk_...`) or secret (`sk_...`) API key.
  final String apiKey;

  /// Finite per-request timeout.
  final Duration timeout;

  /// Whether cookie transport semantics are enabled for this client.
  final bool persistCookies;

  final http.Client _client;
  final bool _ownsClient;
  String? _refreshCookie;

  /// Creates an authenticated [AnonHttpClient].
  AnonHttpClient({
    required this.apiKey,
    String baseUrl = defaultAnonSessionBaseUrl,
    http.Client? httpClient,
    this.timeout = defaultHttpTimeout,
    this.persistCookies = false,
  })  : baseUrl = _stripTrailingSlashes(baseUrl),
        _client = httpClient ?? http.Client(),
        _ownsClient = httpClient == null;

  /// Underlying [http.Client] used for network calls.
  http.Client get rawClient => _client;

  /// Current `as_refresh` cookie value held in this client's isolated cookie
  /// state, or `null` when stateless or unset.
  String? get refreshCookie => persistCookies ? _refreshCookie : null;

  /// Sets or clears the isolated `as_refresh` cookie value when
  /// [persistCookies] is `true`.
  void setRefreshCookie(String? value) {
    if (!persistCookies) {
      return;
    }
    _refreshCookie = (value == null || value.isEmpty) ? null : value;
  }

  /// Applies a parsed [RefreshCookieUpdate] to this client's isolated cookie
  /// state when [persistCookies] is `true`.
  void applyRefreshCookieUpdate(RefreshCookieUpdate update) {
    if (!persistCookies) {
      return;
    }
    switch (update.kind) {
      case RefreshCookieUpdateKind.set:
        _refreshCookie = update.value;
      case RefreshCookieUpdateKind.cleared:
        _refreshCookie = null;
      case RefreshCookieUpdateKind.unchanged:
        break;
    }
  }

  /// Clears any in-memory `as_refresh` cookie held by this client.
  void clearCookies() {
    _refreshCookie = null;
  }

  /// Closes the underlying [http.Client] if it was created by this instance.
  void close() {
    if (_ownsClient) {
      _client.close();
    }
  }

  /// Sends an authenticated JSON HTTP request and parses the response body.
  Future<HttpJsonResponse> requestJson(
    String method,
    String path, {
    Object? body,
    Map<String, String>? extraHeaders,
  }) async {
    final uri = Uri.parse('$baseUrl$path');
    final req = http.Request(method, uri);

    if (extraHeaders != null) {
      extraHeaders.forEach((key, value) {
        req.headers[key] = value;
      });
    }

    req.headers['authorization'] = 'Bearer $apiKey';

    if (persistCookies &&
        _refreshCookie != null &&
        _refreshCookie!.isNotEmpty &&
        !_hasHeader(req.headers, 'cookie')) {
      req.headers['cookie'] = 'as_refresh=$_refreshCookie';
    }

    if (body != null) {
      req.headers['content-type'] = 'application/json';
      req.body = jsonEncode(body);
    }

    final http.Response response;
    try {
      final streamed = await _client.send(req).timeout(timeout);
      response = await http.Response.fromStream(streamed).timeout(timeout);
    } on TimeoutException catch (err) {
      throw AnonSessionException(
        504,
        'request_timeout',
        'AnonSession HTTP request timed out: ${err.message ?? timeout}',
      );
    } catch (err) {
      throw AnonSessionException(
        503,
        'network_error',
        'AnonSession HTTP request failed: $err',
      );
    }

    final setCookies = extractSetCookieHeaders(response);
    final refreshCookieUpdate = parseRefreshCookieUpdate(setCookies);

    final text = response.body;
    final parsed = _tryDecodeJson(text);
    final requestId = response.headers['x-request-id'];
    final retryAfter = int.tryParse(response.headers['retry-after'] ?? '');

    if (response.statusCode < 200 || response.statusCode >= 300) {
      final details = _readErrorDetails(parsed, response.statusCode, text);
      throw AnonSessionException(
        response.statusCode,
        details.code,
        details.message,
        requestId: requestId,
        retryAfter: retryAfter,
      );
    }

    return HttpJsonResponse(
      statusCode: response.statusCode,
      data: parsed,
      headers: Map<String, String>.unmodifiable(response.headers),
      setCookieHeaders: List<String>.unmodifiable(setCookies),
      refreshCookieUpdate: refreshCookieUpdate,
    );
  }
}

/// Extracts individual `Set-Cookie` header values from an [http.Response].
List<String> extractSetCookieHeaders(http.Response response) {
  final split = response.headersSplitValues['set-cookie'];
  if (split != null && split.isNotEmpty) {
    return split;
  }
  final raw = response.headers['set-cookie'];
  if (raw != null && raw.isNotEmpty) {
    return <String>[raw];
  }
  return const <String>[];
}

/// Parses `Set-Cookie` header values strictly for the `as_refresh` cookie,
/// ignoring all other cookies.
RefreshCookieUpdate parseRefreshCookieUpdate(List<String> setCookies) {
  var result = const RefreshCookieUpdate.unchanged();
  for (final header in setCookies) {
    final segments = header.split(';');
    if (segments.isEmpty) {
      continue;
    }
    final pair = segments.first.trim();
    final eqIdx = pair.indexOf('=');
    if (eqIdx <= 0) {
      continue;
    }
    final name = pair.substring(0, eqIdx).trim();
    if (name != 'as_refresh') {
      continue;
    }
    final value = pair.substring(eqIdx + 1).trim();
    var expired = value.isEmpty;
    for (var i = 1; i < segments.length; i++) {
      final attr = segments[i].trim().toLowerCase();
      if (attr.startsWith('max-age=')) {
        final rawAge = attr.substring('max-age='.length).trim();
        final parsedAge = int.tryParse(rawAge);
        if (parsedAge != null && parsedAge <= 0) {
          expired = true;
        }
      } else if (attr.startsWith('expires=') && attr.contains('1970')) {
        expired = true;
      }
    }
    result = expired
        ? const RefreshCookieUpdate.cleared()
        : RefreshCookieUpdate.set(value);
  }
  return result;
}

/// Performs a case-insensitive header lookup on [headers].
///
/// Supports values typed as `String` or `List<String>` (matching Shelf, Dart
/// Frog, and `dart:io` header maps).
String? getHeaderCaseInsensitive(Map<String, Object?>? headers, String name) {
  if (headers == null || headers.isEmpty) {
    return null;
  }
  final target = name.toLowerCase();
  for (final entry in headers.entries) {
    if (entry.key.toLowerCase() == target) {
      final value = entry.value;
      if (value is String) {
        return value;
      }
      if (value is List<Object?>) {
        final strings = value.whereType<String>().toList();
        if (strings.isNotEmpty) {
          return strings.join('; ');
        }
      }
    }
  }
  return null;
}

/// Extracts a named cookie value from incoming HTTP request [headers].
///
/// Defaults to looking up `'as_refresh'`. Returns `null` when absent.
String? extractCookieFromHeaders(
  Map<String, Object?>? headers, {
  String name = 'as_refresh',
}) {
  if (headers == null || headers.isEmpty || name.isEmpty) {
    return null;
  }
  final prefix = '$name=';
  for (final entry in headers.entries) {
    if (entry.key.toLowerCase() != 'cookie') {
      continue;
    }
    final rawValues = <String>[];
    final value = entry.value;
    if (value is String) {
      rawValues.add(value);
    } else if (value is List<Object?>) {
      rawValues.addAll(value.whereType<String>());
    }
    for (final raw in rawValues) {
      for (final part in raw.split(';')) {
        final trimmed = part.trim();
        if (trimmed.startsWith(prefix)) {
          final cookieVal = trimmed.substring(prefix.length);
          if (cookieVal.isNotEmpty) {
            return cookieVal;
          }
        }
      }
    }
  }
  return null;
}

/// Extracts a Bearer token from the `Authorization` header of incoming HTTP
/// [headers].
///
/// Returns the trimmed token string, or `null` when missing or not using the
/// `Bearer` scheme.
String? extractBearerFromHeaders(Map<String, Object?>? headers) {
  final auth = getHeaderCaseInsensitive(headers, 'authorization')?.trim();
  if (auth == null || auth.length <= 7) {
    return null;
  }
  if (auth.substring(0, 6).toLowerCase() != 'bearer') {
    return null;
  }
  final separator = auth.codeUnitAt(6);
  if (separator != 0x20 && separator != 0x09) {
    return null;
  }
  final token = auth.substring(7).trim();
  return token.isEmpty ? null : token;
}

String _stripTrailingSlashes(String url) {
  var end = url.length;
  while (end > 0 && url.codeUnitAt(end - 1) == 0x2f) {
    end--;
  }
  return url.substring(0, end);
}

bool _hasHeader(Map<String, String> headers, String name) {
  final target = name.toLowerCase();
  for (final key in headers.keys) {
    if (key.toLowerCase() == target) {
      return true;
    }
  }
  return false;
}

Object? _tryDecodeJson(String text) {
  if (text.isEmpty) {
    return null;
  }
  try {
    return jsonDecode(text);
  } catch (_) {
    return null;
  }
}

({String code, String message}) _readErrorDetails(
  Object? parsed,
  int status,
  String fallbackText,
) {
  if (parsed is Map<String, Object?>) {
    String? code;
    String? message;
    final nested = parsed['error'];
    if (nested is Map<String, Object?>) {
      if (nested['code'] is String && (nested['code']! as String).isNotEmpty) {
        code = nested['code']! as String;
      }
      if (nested['message'] is String &&
          (nested['message']! as String).isNotEmpty) {
        message = nested['message']! as String;
      }
    }
    if (code == null &&
        parsed['code'] is String &&
        (parsed['code']! as String).isNotEmpty) {
      code = parsed['code']! as String;
    }
    if (message == null &&
        parsed['message'] is String &&
        (parsed['message']! as String).isNotEmpty) {
      message = parsed['message']! as String;
    }
    return (
      code: code ?? 'http_$status',
      message: message ??
          (fallbackText.isNotEmpty
              ? fallbackText
              : 'Request failed with status $status'),
    );
  }

  return (
    code: 'http_$status',
    message: fallbackText.isNotEmpty
        ? fallbackText
        : 'Request failed with status $status',
  );
}
