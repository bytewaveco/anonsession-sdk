#include "anonsession/types.hpp"

#include <string>

#include "anonsession/error.hpp"

namespace anonsession {

namespace {

void require_object(const JsonValue& j, std::string_view type_name) {
  if (!j.is_object()) {
    throw AnonSessionError(
        502, "invalid_response", "Expected JSON object for " + std::string(type_name));
  }
}

std::string req_string(const JsonValue& j, const char* field, std::string_view type_name) {
  auto it = j.find(field);
  if (it == j.end() || !it->is_string()) {
    throw AnonSessionError(
        502,
        "invalid_response",
        "Missing or invalid string field '" + std::string(field) + "' in " +
            std::string(type_name));
  }
  return it->get<std::string>();
}

std::optional<std::string> opt_string(const JsonValue& j, const char* field) {
  auto it = j.find(field);
  if (it == j.end() || it->is_null()) {
    return std::nullopt;
  }
  if (!it->is_string()) {
    return std::nullopt;
  }
  return it->get<std::string>();
}

std::int64_t req_i64(const JsonValue& j, const char* field, std::string_view type_name) {
  auto it = j.find(field);
  if (it == j.end() || !it->is_number()) {
    throw AnonSessionError(
        502,
        "invalid_response",
        "Missing or invalid integer field '" + std::string(field) + "' in " +
            std::string(type_name));
  }
  return it->get<std::int64_t>();
}

std::optional<std::int64_t> opt_i64(const JsonValue& j, const char* field) {
  auto it = j.find(field);
  if (it == j.end() || it->is_null() || !it->is_number()) {
    return std::nullopt;
  }
  return it->get<std::int64_t>();
}

bool opt_bool(const JsonValue& j, const char* field, bool fallback = false) {
  auto it = j.find(field);
  if (it == j.end() || !it->is_boolean()) {
    return fallback;
  }
  return it->get<bool>();
}

}  // namespace

std::string_view to_string(SigningAlg alg) noexcept {
  switch (alg) {
    case SigningAlg::ES256:
      return "ES256";
    case SigningAlg::ML_DSA_44:
      return "ML-DSA-44";
    case SigningAlg::ML_DSA_65:
      return "ML-DSA-65";
    case SigningAlg::RS256:
      return "RS256";
  }
  return "ES256";
}

std::optional<SigningAlg> parse_signing_alg(std::string_view value) noexcept {
  if (value == "ES256") return SigningAlg::ES256;
  if (value == "ML-DSA-44") return SigningAlg::ML_DSA_44;
  if (value == "ML-DSA-65") return SigningAlg::ML_DSA_65;
  if (value == "RS256") return SigningAlg::RS256;
  return std::nullopt;
}

std::string_view to_string(SessionTransport transport) noexcept {
  switch (transport) {
    case SessionTransport::Bearer:
      return "bearer";
    case SessionTransport::Cookie:
      return "cookie";
  }
  return "bearer";
}

std::optional<SessionTransport> parse_session_transport(std::string_view value) noexcept {
  if (value == "bearer") return SessionTransport::Bearer;
  if (value == "cookie") return SessionTransport::Cookie;
  return std::nullopt;
}

std::string_view to_string(SessionType session_type) noexcept {
  switch (session_type) {
    case SessionType::Human:
      return "human";
    case SessionType::Agent:
      return "agent";
  }
  return "human";
}

std::optional<SessionType> parse_session_type(std::string_view value) noexcept {
  if (value == "human") return SessionType::Human;
  if (value == "agent") return SessionType::Agent;
  return std::nullopt;
}

std::string_view to_string(AbuseMode mode) noexcept {
  switch (mode) {
    case AbuseMode::None:
      return "none";
    case AbuseMode::Adaptive:
      return "adaptive";
    case AbuseMode::Turnstile:
      return "turnstile";
    case AbuseMode::Pow:
      return "pow";
    case AbuseMode::Challenge:
      return "challenge";
  }
  return "none";
}

std::optional<AbuseMode> parse_abuse_mode(std::string_view value) noexcept {
  if (value == "none") return AbuseMode::None;
  if (value == "adaptive") return AbuseMode::Adaptive;
  if (value == "turnstile") return AbuseMode::Turnstile;
  if (value == "pow") return AbuseMode::Pow;
  if (value == "challenge") return AbuseMode::Challenge;
  return std::nullopt;
}

std::string_view to_string(ClaimMode mode) noexcept {
  switch (mode) {
    case ClaimMode::Redirect:
      return "redirect";
    case ClaimMode::Embedded:
      return "embedded";
    case ClaimMode::Handoff:
      return "handoff";
    case ClaimMode::Deferred:
      return "deferred";
  }
  return "embedded";
}

std::optional<ClaimMode> parse_claim_mode(std::string_view value) noexcept {
  if (value == "redirect") return ClaimMode::Redirect;
  if (value == "embedded") return ClaimMode::Embedded;
  if (value == "handoff") return ClaimMode::Handoff;
  if (value == "deferred") return ClaimMode::Deferred;
  return std::nullopt;
}

std::string_view to_string(PrincipalStatus status) noexcept {
  switch (status) {
    case PrincipalStatus::Active:
      return "active";
    case PrincipalStatus::Claimed:
      return "claimed";
    case PrincipalStatus::Merged:
      return "merged";
    case PrincipalStatus::Expired:
      return "expired";
    case PrincipalStatus::Revoked:
      return "revoked";
  }
  return "active";
}

std::optional<PrincipalStatus> parse_principal_status(std::string_view value) noexcept {
  if (value == "active") return PrincipalStatus::Active;
  if (value == "claimed") return PrincipalStatus::Claimed;
  if (value == "merged") return PrincipalStatus::Merged;
  if (value == "expired") return PrincipalStatus::Expired;
  if (value == "revoked") return PrincipalStatus::Revoked;
  return std::nullopt;
}

std::string_view to_string(ClaimOutcomeKind kind) noexcept {
  switch (kind) {
    case ClaimOutcomeKind::Promoted:
      return "promoted";
    case ClaimOutcomeKind::Merged:
      return "merged";
  }
  return "promoted";
}

std::optional<ClaimOutcomeKind> parse_claim_outcome_kind(std::string_view value) noexcept {
  if (value == "promoted") return ClaimOutcomeKind::Promoted;
  if (value == "merged") return ClaimOutcomeKind::Merged;
  return std::nullopt;
}

std::string_view to_string(HandoffStatus status) noexcept {
  switch (status) {
    case HandoffStatus::Pending:
      return "pending";
    case HandoffStatus::Redeemed:
      return "redeemed";
    case HandoffStatus::Expired:
      return "expired";
  }
  return "pending";
}

std::optional<HandoffStatus> parse_handoff_status(std::string_view value) noexcept {
  if (value == "pending") return HandoffStatus::Pending;
  if (value == "redeemed") return HandoffStatus::Redeemed;
  if (value == "expired") return HandoffStatus::Expired;
  return std::nullopt;
}

std::string_view to_string(SessionKind kind) noexcept {
  switch (kind) {
    case SessionKind::Authenticated:
      return "authenticated";
    case SessionKind::Anonymous:
      return "anonymous";
    case SessionKind::None:
      return "none";
  }
  return "none";
}

std::string_view to_string(WebhookEventType type) noexcept {
  switch (type) {
    case WebhookEventType::PrincipalPromoted:
      return "principal.promoted";
    case WebhookEventType::PrincipalMerged:
      return "principal.merged";
    case WebhookEventType::PrincipalExpired:
      return "principal.expired";
  }
  return "principal.promoted";
}

std::optional<WebhookEventType> parse_webhook_event_type(std::string_view value) noexcept {
  if (value == "principal.promoted") return WebhookEventType::PrincipalPromoted;
  if (value == "principal.merged") return WebhookEventType::PrincipalMerged;
  if (value == "principal.expired") return WebhookEventType::PrincipalExpired;
  return std::nullopt;
}

JsonObject parse_context_json(std::string_view raw) {
  if (raw.empty()) {
    return JsonObject::object();
  }
  auto parsed = JsonValue::parse(raw.begin(), raw.end(), nullptr, false);
  if (parsed.is_discarded() || !parsed.is_object()) {
    return JsonObject::object();
  }
  return parsed;
}

PowChallengeResponse parse_pow_challenge_response(const JsonValue& j) {
  require_object(j, "PowChallengeResponse");
  PowChallengeResponse out;
  out.challenge = req_string(j, "challenge", "PowChallengeResponse");
  out.difficulty = static_cast<int>(req_i64(j, "difficulty", "PowChallengeResponse"));
  out.algorithm = opt_string(j, "algorithm").value_or("sha256-leading-zero-bits");
  out.expires_at = opt_i64(j, "expires_at").value_or(0);
  return out;
}

AnonJwtClaims parse_anon_jwt_claims(const JsonValue& j) {
  require_object(j, "AnonJwtClaims");
  AnonJwtClaims out;
  out.iss = opt_string(j, "iss").value_or("");
  out.sub = opt_string(j, "sub").value_or("");
  if (auto it = j.find("aud"); it != j.end()) {
    if (it->is_string()) {
      out.aud = it->get<std::string>();
    } else if (it->is_array() && !it->empty() && (*it)[0].is_string()) {
      out.aud = (*it)[0].get<std::string>();
    }
  }
  out.iat = opt_i64(j, "iat").value_or(0);
  out.exp = opt_i64(j, "exp").value_or(0);
  out.jti = opt_string(j, "jti").value_or("");
  out.anon = opt_bool(j, "anon", false);
  out.sid = opt_string(j, "sid").value_or("");
  if (auto it = j.find("ctx"); it != j.end() && it->is_object()) {
    out.ctx = *it;
  } else {
    out.ctx = JsonObject::object();
  }
  return out;
}

MintSessionResponse parse_mint_session_response(const JsonValue& j) {
  require_object(j, "MintSessionResponse");
  MintSessionResponse out;
  out.principal_id = req_string(j, "principal_id", "MintSessionResponse");
  out.access_token = req_string(j, "access_token", "MintSessionResponse");
  out.refresh_token = opt_string(j, "refresh_token");
  out.token_type = opt_string(j, "token_type").value_or("Bearer");
  out.expires_in = opt_i64(j, "expires_in").value_or(0);
  out.expires_at = req_i64(j, "expires_at", "MintSessionResponse");
  out.alg = opt_string(j, "alg").value_or("ES256");
  out.deduped = opt_bool(j, "deduped", false);
  if (auto raw_st = opt_string(j, "session_type"); raw_st.has_value()) {
    out.session_type = parse_session_type(*raw_st);
  }
  return out;
}

RefreshSessionResponse parse_refresh_session_response(const JsonValue& j) {
  require_object(j, "RefreshSessionResponse");
  RefreshSessionResponse out;
  out.principal_id = req_string(j, "principal_id", "RefreshSessionResponse");
  out.access_token = req_string(j, "access_token", "RefreshSessionResponse");
  out.refresh_token = opt_string(j, "refresh_token");
  out.token_type = opt_string(j, "token_type").value_or("Bearer");
  out.expires_in = opt_i64(j, "expires_in").value_or(0);
  out.expires_at = req_i64(j, "expires_at", "RefreshSessionResponse");
  out.alg = opt_string(j, "alg").value_or("ES256");
  return out;
}

RedirectClaimStarted parse_redirect_claim_started(const JsonValue& j) {
  require_object(j, "RedirectClaimStarted");
  RedirectClaimStarted out;
  out.ticket_id = req_string(j, "ticket_id", "RedirectClaimStarted");
  out.state = req_string(j, "state", "RedirectClaimStarted");
  out.expires_at = opt_i64(j, "expires_at").value_or(0);
  return out;
}

HandoffClaimStarted parse_handoff_claim_started(const JsonValue& j) {
  require_object(j, "HandoffClaimStarted");
  HandoffClaimStarted out;
  out.handoff_id = req_string(j, "handoff_id", "HandoffClaimStarted");
  out.claim_code = req_string(j, "claim_code", "HandoffClaimStarted");
  out.expires_at = opt_i64(j, "expires_at").value_or(0);
  return out;
}

ClaimOutcome parse_claim_outcome(const JsonValue& j) {
  require_object(j, "ClaimOutcome");
  ClaimOutcome out;
  const std::string outcome_str = req_string(j, "outcome", "ClaimOutcome");
  auto parsed_outcome = parse_claim_outcome_kind(outcome_str);
  if (!parsed_outcome.has_value()) {
    throw AnonSessionError(
        502, "invalid_response", "Unknown ClaimOutcome.outcome: " + outcome_str);
  }
  out.outcome = *parsed_outcome;
  out.principal_id = req_string(j, "principal_id", "ClaimOutcome");
  out.merged_from_principal_id = opt_string(j, "merged_from_principal_id");
  out.provider = req_string(j, "provider", "ClaimOutcome");
  out.provider_user_id = req_string(j, "provider_user_id", "ClaimOutcome");
  out.context_json = opt_string(j, "context_json").value_or("{}");
  out.should_write_external_id = opt_bool(j, "should_write_external_id", false);
  out.idempotent_replay = opt_bool(j, "idempotent_replay", false);
  return out;
}

HandoffPollResponse parse_handoff_poll_response(const JsonValue& j) {
  require_object(j, "HandoffPollResponse");
  HandoffPollResponse out;
  const std::string status_str = req_string(j, "status", "HandoffPollResponse");
  auto parsed_status = parse_handoff_status(status_str);
  if (!parsed_status.has_value()) {
    throw AnonSessionError(
        502, "invalid_response", "Unknown HandoffPollResponse.status: " + status_str);
  }
  out.status = *parsed_status;
  if (auto it = j.find("claim"); it != j.end() && !it->is_null()) {
    out.claim = parse_claim_outcome(*it);
  }
  return out;
}

DeferredClaimCreated parse_deferred_claim_created(const JsonValue& j) {
  require_object(j, "DeferredClaimCreated");
  DeferredClaimCreated out;
  out.ticket_id = req_string(j, "ticket_id", "DeferredClaimCreated");
  out.deferred_token = req_string(j, "deferred_token", "DeferredClaimCreated");
  out.expires_at = opt_i64(j, "expires_at").value_or(0);
  return out;
}

PrincipalInfo parse_principal_info(const JsonValue& j) {
  require_object(j, "PrincipalInfo");
  PrincipalInfo out;
  out.id = req_string(j, "id", "PrincipalInfo");
  out.project_id = req_string(j, "project_id", "PrincipalInfo");
  const std::string status_str = req_string(j, "status", "PrincipalInfo");
  auto parsed_status = parse_principal_status(status_str);
  if (!parsed_status.has_value()) {
    throw AnonSessionError(
        502, "invalid_response", "Unknown PrincipalInfo.status: " + status_str);
  }
  out.status = *parsed_status;
  out.merged_into_id = opt_string(j, "merged_into_id");
  out.context_json = opt_string(j, "context_json").value_or("{}");
  out.created_at = opt_i64(j, "created_at").value_or(0);
  out.last_seen_at = opt_i64(j, "last_seen_at").value_or(0);
  out.expires_at = opt_i64(j, "expires_at").value_or(0);
  out.claimed_at = opt_i64(j, "claimed_at");
  if (auto raw_st = opt_string(j, "session_type"); raw_st.has_value()) {
    out.session_type = parse_session_type(*raw_st);
  }
  return out;
}

ResolveProviderResponse parse_resolve_provider_response(const JsonValue& j) {
  require_object(j, "ResolveProviderResponse");
  ResolveProviderResponse out;
  out.found = opt_bool(j, "found", false);
  out.principal_id = opt_string(j, "principal_id");
  out.external_id_synced = opt_bool(j, "external_id_synced", false);
  return out;
}

}  // namespace anonsession
