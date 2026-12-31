import 'package:anonsession/anonsession.dart';
import 'package:test/test.dart';

void main() {
  group('AnonSessionPolicy', () {
    test('isAllowedSigningAlg enforces strict allowlist', () {
      expect(AnonSessionPolicy.allowedSigningAlgs, <String>[
        'ES256',
        'ML-DSA-44',
        'ML-DSA-65',
        'RS256',
      ]);
      for (final alg in AnonSessionPolicy.allowedSigningAlgs) {
        expect(AnonSessionPolicy.isAllowedSigningAlg(alg), isTrue);
      }
      for (final bad in <String>['none', 'HS256', 'EdDSA', 'PS256', '']) {
        expect(AnonSessionPolicy.isAllowedSigningAlg(bad), isFalse);
      }
    });

    test('validateJwtHeaderPolicy checks missing, disallowed, and mismatch',
        () {
      expect(
        AnonSessionPolicy.validateJwtHeaderPolicy(null, 'k1', null).code,
        'missing_jwt_header',
      );
      expect(
        AnonSessionPolicy.validateJwtHeaderPolicy('ES256', '', null).code,
        'missing_jwt_header',
      );
      expect(
        AnonSessionPolicy.validateJwtHeaderPolicy('HS256', 'k1', null).code,
        'disallowed_alg',
      );
      expect(
        AnonSessionPolicy.validateJwtHeaderPolicy('none', 'k1', null).code,
        'disallowed_alg',
      );
      expect(
        AnonSessionPolicy.validateJwtHeaderPolicy('ES256', 'k1', 'RS256').code,
        'alg_mismatch',
      );
      expect(
        AnonSessionPolicy.validateJwtHeaderPolicy('ES256', 'k1', 'ES256').ok,
        isTrue,
      );
      expect(
        AnonSessionPolicy.validateJwtHeaderPolicy('ML-DSA-65', 'k2', null).ok,
        isTrue,
      );
    });

    test('validateJwtClaimsPolicy enforces all claim rules and skew clamping',
        () {
      const cfg = JwtClaimsPolicyConfig(
        nowSec: 1000,
        clockToleranceSec: 30,
        expectedIssuer: 'https://api.anonsession.com/v1/projects/prj_1',
        requireAudience: true,
        requireAnon: true,
        requireExp: true,
      );

      expect(
        AnonSessionPolicy.validateJwtClaimsPolicy(
          const JwtClaimsPolicyInput(
            audMatch: true,
            iss: 'https://api.anonsession.com/v1/projects/prj_1',
            sub: 'prn_1',
            anon: true,
          ),
          cfg,
        ).code,
        'missing_exp',
      );

      expect(
        AnonSessionPolicy.validateJwtClaimsPolicy(
          const JwtClaimsPolicyInput(
            exp: 969,
            audMatch: true,
            iss: 'https://api.anonsession.com/v1/projects/prj_1',
            sub: 'prn_1',
            anon: true,
          ),
          cfg,
        ).code,
        'token_expired',
      );

      expect(
        AnonSessionPolicy.validateJwtClaimsPolicy(
          const JwtClaimsPolicyInput(
            exp: 970,
            nbf: 1030,
            audMatch: true,
            iss: 'https://api.anonsession.com/v1/projects/prj_1',
            sub: 'prn_1',
            anon: true,
          ),
          cfg,
        ).ok,
        isTrue,
      );

      expect(
        AnonSessionPolicy.validateJwtClaimsPolicy(
          const JwtClaimsPolicyInput(
            exp: 1100,
            nbf: 1031,
            audMatch: true,
            iss: 'https://api.anonsession.com/v1/projects/prj_1',
            sub: 'prn_1',
            anon: true,
          ),
          cfg,
        ).code,
        'token_not_yet_valid',
      );

      expect(
        AnonSessionPolicy.validateJwtClaimsPolicy(
          const JwtClaimsPolicyInput(
            exp: 1100,
            audMatch: true,
            iss: 'https://wrong.example',
            sub: 'prn_1',
            anon: true,
          ),
          cfg,
        ).code,
        'invalid_issuer',
      );

      expect(
        AnonSessionPolicy.validateJwtClaimsPolicy(
          const JwtClaimsPolicyInput(
            exp: 1100,
            audMatch: false,
            iss: 'https://api.anonsession.com/v1/projects/prj_1',
            sub: 'prn_1',
            anon: true,
          ),
          cfg,
        ).code,
        'invalid_audience',
      );

      expect(
        AnonSessionPolicy.validateJwtClaimsPolicy(
          const JwtClaimsPolicyInput(
            exp: 1100,
            audMatch: true,
            iss: 'https://api.anonsession.com/v1/projects/prj_1',
            sub: '',
            anon: true,
          ),
          cfg,
        ).code,
        'missing_subject',
      );

      expect(
        AnonSessionPolicy.validateJwtClaimsPolicy(
          const JwtClaimsPolicyInput(
            exp: 1100,
            audMatch: true,
            iss: 'https://api.anonsession.com/v1/projects/prj_1',
            sub: 'prn_1',
            anon: false,
          ),
          cfg,
        ).code,
        'not_anonymous',
      );

      // Negative tolerance clamps to 0.
      expect(
        AnonSessionPolicy.validateJwtClaimsPolicy(
          const JwtClaimsPolicyInput(
            exp: 999,
            audMatch: true,
            sub: 'prn_1',
          ),
          const JwtClaimsPolicyConfig(
            nowSec: 1000,
            clockToleranceSec: -10,
            requireAudience: false,
            requireAnon: false,
          ),
        ).code,
        'token_expired',
      );
    });

    test('isWebhookTimestampValid enforces replay bounds', () {
      expect(
          AnonSessionPolicy.isWebhookTimestampValid(1000, 1300, 300), isTrue);
      expect(
          AnonSessionPolicy.isWebhookTimestampValid(1300, 1000, 300), isTrue);
      expect(
          AnonSessionPolicy.isWebhookTimestampValid(1000, 1301, 300), isFalse);
      expect(
          AnonSessionPolicy.isWebhookTimestampValid(1301, 1000, 300), isFalse);
      expect(AnonSessionPolicy.isWebhookTimestampValid(0, 100, 300), isFalse);
      expect(AnonSessionPolicy.isWebhookTimestampValid(100, 100, -1), isFalse);
    });

    test('leadingZeroBitsByte and leadingZeroBits4 count exact bits', () {
      expect(AnonSessionPolicy.leadingZeroBitsByte(0x00), 8);
      expect(AnonSessionPolicy.leadingZeroBitsByte(0x01), 7);
      expect(AnonSessionPolicy.leadingZeroBitsByte(0x02), 6);
      expect(AnonSessionPolicy.leadingZeroBitsByte(0x04), 5);
      expect(AnonSessionPolicy.leadingZeroBitsByte(0x08), 4);
      expect(AnonSessionPolicy.leadingZeroBitsByte(0x10), 3);
      expect(AnonSessionPolicy.leadingZeroBitsByte(0x20), 2);
      expect(AnonSessionPolicy.leadingZeroBitsByte(0x40), 1);
      expect(AnonSessionPolicy.leadingZeroBitsByte(0x80), 0);

      expect(AnonSessionPolicy.leadingZeroBits4(0x00, 0x00, 0x00, 0x00), 32);
      expect(AnonSessionPolicy.leadingZeroBits4(0x00, 0x00, 0x0f, 0xff), 20);
      expect(AnonSessionPolicy.leadingZeroBits4(0x00, 0x10, 0x00, 0x00), 11);
      expect(AnonSessionPolicy.leadingZeroBits4(0x40, 0x00, 0x00, 0x00), 1);
    });

    test('shouldRefreshAccessToken respects leeway and clamping', () {
      expect(
        AnonSessionPolicy.shouldRefreshAccessToken(
          hasToken: false,
          expiresAt: 2000,
          nowSec: 1000,
          leewaySec: 45,
        ),
        isTrue,
      );
      expect(
        AnonSessionPolicy.shouldRefreshAccessToken(
          hasToken: true,
          expiresAt: 1046,
          nowSec: 1000,
          leewaySec: 45,
        ),
        isFalse,
      );
      expect(
        AnonSessionPolicy.shouldRefreshAccessToken(
          hasToken: true,
          expiresAt: 1045,
          nowSec: 1000,
          leewaySec: 45,
        ),
        isTrue,
      );
      expect(
        AnonSessionPolicy.shouldRefreshAccessToken(
          hasToken: true,
          expiresAt: 1001,
          nowSec: 1000,
          leewaySec: -20,
        ),
        isFalse,
      );
    });

    test('shouldRetryWithPow matches only eligible 403 challenge responses',
        () {
      expect(
        AnonSessionPolicy.shouldRetryWithPow(
          const AutoPowRetryContext(
            autoPow: true,
            hasTurnstileToken: false,
            status: 403,
            errorCode: 'pow_required',
          ),
        ),
        isTrue,
      );
      expect(
        AnonSessionPolicy.shouldRetryWithPow(
          const AutoPowRetryContext(
            autoPow: true,
            hasTurnstileToken: false,
            status: 403,
            errorCode: 'challenge_required',
          ),
        ),
        isTrue,
      );
      expect(
        AnonSessionPolicy.shouldRetryWithPow(
          const AutoPowRetryContext(
            autoPow: false,
            hasTurnstileToken: false,
            status: 403,
            errorCode: 'pow_required',
          ),
        ),
        isFalse,
      );
      expect(
        AnonSessionPolicy.shouldRetryWithPow(
          const AutoPowRetryContext(
            autoPow: true,
            hasTurnstileToken: true,
            status: 403,
            errorCode: 'challenge_required',
          ),
        ),
        isFalse,
      );
      expect(
        AnonSessionPolicy.shouldRetryWithPow(
          const AutoPowRetryContext(
            autoPow: true,
            hasTurnstileToken: false,
            status: 429,
            errorCode: 'pow_required',
          ),
        ),
        isFalse,
      );
    });

    test('selectSessionKind never downgrades authenticated users', () {
      expect(
        AnonSessionPolicy.selectSessionKind(
          hasProviderUser: true,
          hasValidAnonClaims: true,
        ),
        SessionKind.authenticated,
      );
      expect(
        AnonSessionPolicy.selectSessionKind(
          hasProviderUser: false,
          hasValidAnonClaims: true,
        ),
        SessionKind.anonymous,
      );
      expect(
        AnonSessionPolicy.selectSessionKind(
          hasProviderUser: false,
          hasValidAnonClaims: false,
        ),
        SessionKind.none,
      );
    });

    test(
        'isDefinitiveRefreshAuthError distinguishes definitive 401 from transient',
        () {
      for (final code in <String>[
        'missing_refresh_token',
        'invalid_refresh_token',
        'refresh_token_expired',
        'refresh_token_revoked',
        'refresh_token_reused',
        'principal_not_active',
      ]) {
        expect(
            AnonSessionPolicy.isDefinitiveRefreshAuthError(401, code), isTrue);
        expect(
            AnonSessionPolicy.isDefinitiveRefreshAuthError(500, code), isFalse);
      }
      expect(AnonSessionPolicy.isDefinitiveRefreshAuthError(401, 'unknown'),
          isFalse);
      expect(
          AnonSessionPolicy.isDefinitiveRefreshAuthError(429, 'rate_limited'),
          isFalse);
      expect(
          AnonSessionPolicy.isDefinitiveRefreshAuthError(503, 'network_error'),
          isFalse);
    });

    test('verified email and canonical principal ID helpers', () {
      expect(AnonSessionPolicy.canSendVerifiedEmail('a@b.com', true), isTrue);
      expect(AnonSessionPolicy.canSendVerifiedEmail('a@b.com', false), isFalse);
      expect(AnonSessionPolicy.canSendVerifiedEmail('', true), isFalse);
      expect(AnonSessionPolicy.canSendVerifiedEmail(null, true), isFalse);

      expect(
          AnonSessionPolicy.extractVerifiedEmail('a@b.com', true), 'a@b.com');
      expect(AnonSessionPolicy.extractVerifiedEmail('a@b.com', false), isNull);

      expect(AnonSessionPolicy.isCanonicalPrincipalId('prn_01abc'), isTrue);
      expect(AnonSessionPolicy.isCanonicalPrincipalId('prn_'), isFalse);
      expect(AnonSessionPolicy.isCanonicalPrincipalId('usr_123'), isFalse);
      expect(AnonSessionPolicy.isCanonicalPrincipalId(null), isFalse);

      expect(
        AnonSessionPolicy.resolveAuthenticatedPrincipalId(
          externalId: 'prn_ext',
          resolvedLinkId: 'prn_link',
          providerUserId: 'usr_1',
        ),
        'prn_ext',
      );
      expect(
        AnonSessionPolicy.resolveAuthenticatedPrincipalId(
          externalId: 'legacy_id',
          resolvedLinkId: 'prn_link',
          providerUserId: 'usr_1',
        ),
        'prn_link',
      );
      expect(
        AnonSessionPolicy.resolveAuthenticatedPrincipalId(
          externalId: 'legacy_id',
          resolvedLinkId: null,
          providerUserId: 'usr_1',
        ),
        'usr_1',
      );
    });
  });
}
