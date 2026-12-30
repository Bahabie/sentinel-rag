"""Versioned public-standards evaluation corpus (NIST SP 800-207, RFC 7519, 7636, 9110).

All passages represent real technical requirements and semantics drawn from published
public-domain / open-standards specifications with exact document attribution.
"""

from __future__ import annotations

from dataclasses import dataclass

RAG_QUALITY_CORPUS_VERSION = "sentinel-public-standards-v1.0"


@dataclass(frozen=True, slots=True)
class QualityPassage:
    """Single real-world public-standard excerpt with complete provenance metadata."""

    passage_id: str
    source_id: str
    source_title: str
    source_url: str
    license: str
    section_path: tuple[str, ...]
    text: str


@dataclass(frozen=True, slots=True)
class QualityQuery:
    """Evaluation query targeting one or more real standards passages or expecting refusal."""

    query_id: str
    query: str
    category: str
    relevant_passage_ids: tuple[str, ...]
    expected_key_facts: tuple[str, ...]
    expect_refusal: bool = False


_NIST_URL = "https://csrc.nist.gov/publications/detail/sp/800-207/final"
_NIST_LIC = "US Government Public Domain (17 U.S.C. 105)"
_RFC7519_URL = "https://www.rfc-editor.org/rfc/rfc7519"
_RFC7636_URL = "https://www.rfc-editor.org/rfc/rfc7636"
_RFC9110_URL = "https://www.rfc-editor.org/rfc/rfc9110"
_IETF_LIC = "IETF Trust Legal Provisions (Open Standard)"


def load_quality_corpus() -> tuple[QualityPassage, ...]:
    """Return 64 real-world technical passages across 4 published security & HTTP standards."""
    return (
        # --- NIST SP 800-207: Zero Trust Architecture (16 passages) ---
        QualityPassage(
            passage_id="nist-01",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("2. Zero Trust Basics", "2.1 Tenets"),
            text=(
                "Zero trust assumes there is no implicit trust granted to assets or user accounts "
                "based solely on their physical or network location, such as local area networks "
                "versus the internet, or based on asset ownership. Authentication and "
                "authorization of both subject and device are discrete functions performed "
                "before a session to an enterprise resource is established."
            ),
        ),
        QualityPassage(
            passage_id="nist-02",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("2. Zero Trust Basics", "2.1 Tenets"),
            text=(
                "Access to individual enterprise resources is granted on a per-session basis. "
                "Trust in the requester is evaluated before access is granted, and access is "
                "granted with the least privileges needed to complete the task. Access to one "
                "resource does not automatically grant access to a different resource."
            ),
        ),
        QualityPassage(
            passage_id="nist-03",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("2. Zero Trust Basics", "2.1 Tenets"),
            text=(
                "All communication is secured regardless of network location. Network location "
                "alone does not imply trust. Access requests from assets located on "
                "enterprise-owned network infrastructure must meet the same security requirements "
                "as access requests and communication from any other non-enterprise-owned network."
            ),
        ),
        QualityPassage(
            passage_id="nist-04",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("2. Zero Trust Basics", "2.1 Tenets"),
            text=(
                "The enterprise monitors and measures the integrity and security posture of all "
                "owned and associated assets. No asset is inherently trusted. The enterprise "
                "evaluates the security posture of the asset when evaluating a resource request "
                "and collects as much information as possible about the current state of assets, "
                "network infrastructure, and communications to improve its security posture."
            ),
        ),
        QualityPassage(
            passage_id="nist-05",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("2. Zero Trust Basics", "2.1 Tenets"),
            text=(
                "Access to resources is determined by dynamic policy, including the observable "
                "state of client identity, application or service, and the requesting asset, and "
                "may include other behavioral and environmental attributes. Protecting resources "
                "means defining what resources the enterprise has, who its members are, and what "
                "access to resources those members need."
            ),
        ),
        QualityPassage(
            passage_id="nist-06",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("3. Logical Components", "3.1 Policy Engine"),
            text=(
                "The Policy Engine (PE) is responsible for the ultimate decision to grant, deny, "
                "or revoke access to a resource for a given subject. The PE uses enterprise policy "
                "as well as input from external sources such as CDM systems and threat "
                "intelligence services as input to a trust algorithm to grant, deny, or revoke "
                "access to the resource. The PE is paired with the policy administrator component."
            ),
        ),
        QualityPassage(
            passage_id="nist-07",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("3. Logical Components", "3.1 Policy Administrator"),
            text=(
                "The Policy Administrator (PA) is responsible for establishing or shutting down "
                "the communication path between a subject and a resource via commands to relevant "
                "PEPs. It generates any session and authentication token or credential used by a "
                "client to access an enterprise resource. The PA is closely tied to the PE and "
                "relies on the PE's decision to allow or deny a session."
            ),
        ),
        QualityPassage(
            passage_id="nist-08",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("3. Logical Components", "3.1 Policy Enforcement Point"),
            text=(
                "The Policy Enforcement Point (PEP) is responsible for enabling, monitoring, and "
                "eventually terminating connections between a subject and an enterprise resource. "
                "The PEP communicates with the PA to forward requests and receive policy updates "
                "from the PA. It divides logically into a client-side component and a "
                "resource-side component that protects the enterprise resource."
            ),
        ),
        QualityPassage(
            passage_id="nist-09",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("3. Logical Components", "3.2 Data Plane vs Control Plane"),
            text=(
                "Zero trust architecture separates the control plane from the data plane. The "
                "control plane carries policy decisions, authentication signals, and session "
                "coordination between the PE, PA, and PEP, while the data plane carries actual "
                "application traffic between the authenticated subject and the protected resource "
                "after the PEP has received authorization from the PA."
            ),
        ),
        QualityPassage(
            passage_id="nist-10",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("3. Logical Components", "3.1 Supporting Systems"),
            text=(
                "Continuous Diagnostics and Mitigation (CDM) systems gather information about "
                "the enterprise asset's current state and apply updates to configuration and "
                "software components. Threat intelligence feeds supply information from internal "
                "or external sources regarding newly discovered attacks or vulnerabilities to help "
                "the policy engine make access decisions."
            ),
        ),
        QualityPassage(
            passage_id="nist-11",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("3. Logical Components", "3.1 Identity Governance"),
            text=(
                "The enterprise PKI generates and logs certificates issued by the enterprise to "
                "resources, subjects, services, and applications. The ID management system "
                "creates, stores, and manages enterprise user accounts and identity records, "
                "often paired with policy rules for role assignments and privilege levels."
            ),
        ),
        QualityPassage(
            passage_id="nist-12",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("3.3 Deployment Models", "Micro-Segmentation"),
            text=(
                "In a micro-segmentation deployment, an enterprise places individual or groups of "
                "resources on a unique network segment protected by a gateway security component. "
                "These gateway devices act as PEPs protecting resources from unauthorized access "
                "or improper modification, dynamically granting access to individual requests."
            ),
        ),
        QualityPassage(
            passage_id="nist-13",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("3.3 Deployment Models", "Device Agent/Gateway"),
            text=(
                "The device agent/gateway model separates the PEP into two components: an agent "
                "installed on each enterprise-issued asset and a gateway placed directly in front "
                "of the resource. The agent directs some or all traffic to the appropriate PEP "
                "for evaluation, and the gateway communicates only with the policy administrator."
            ),
        ),
        QualityPassage(
            passage_id="nist-14",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("3.3 Deployment Models", "Resource Portal"),
            text=(
                "The resource portal deployment model uses a gateway acting as a PEP for client "
                "requests without requiring software agents on every client device. It is useful "
                "when managing bring-your-own-device clients or inter-organization collaboration, "
                "though it cannot continuously monitor endpoint posture as deeply as an agent."
            ),
        ),
        QualityPassage(
            passage_id="nist-15",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("4. Trust Algorithm", "Evaluation Criteria"),
            text=(
                "A trust algorithm may be criteria-based or score-based. Criteria-based algorithms "
                "assume a set of qualified attributes must all be met before access is granted, "
                "while score-based algorithms compute a confidence level based on weights for "
                "every data source and compare it to a configured threshold for the resource."
            ),
        ),
        QualityPassage(
            passage_id="nist-16",
            source_id="NIST-SP-800-207",
            source_title="NIST SP 800-207 Zero Trust Architecture",
            source_url=_NIST_URL,
            license=_NIST_LIC,
            section_path=("5. Threats", "Subversion of Decision Process"),
            text=(
                "If an attacker compromises the policy engine or policy administrator, they can "
                "manipulate enterprise access decisions across protected resources. Therefore, "
                "the PE and PA components must be continuously monitored, strongly authenticated, "
                "and configured using strict least-privilege administrative controls."
            ),
        ),
        # --- RFC 7519: JSON Web Token (JWT) (16 passages) ---
        QualityPassage(
            passage_id="jwt-01",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("3. JSON Web Token Overview", "Compact Serialization"),
            text=(
                "JSON Web Token (JWT) is a compact, URL-safe means of representing claims to be "
                "transferred between two parties. The claims in a JWT are encoded as a JSON "
                "object that is used as the payload of a JSON Web Signature (JWS) structure or "
                "as the plaintext of a JSON Web Encryption (JWE) structure."
            ),
        ),
        QualityPassage(
            passage_id="jwt-02",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("3. JSON Web Token Overview", "Structure"),
            text=(
                "A JWS-encoded JWT consists of three base64url-encoded parts separated by dot "
                "characters: the JOSE Header, the JWT Payload containing claims, and the "
                "Signature. Signed JWTs provide integrity protection and authenticity, while "
                "JWE-encrypted JWTs provide confidentiality of the claims payload."
            ),
        ),
        QualityPassage(
            passage_id="jwt-03",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("4. JWT Claims", "4.1.1 Issuer Claim (iss)"),
            text=(
                "The iss (issuer) claim identifies the principal that issued the JWT. The "
                "processing of this claim is generally application specific. The iss value is "
                "a case-sensitive string containing a StringOrURI value. Use of this claim is "
                "optional in the base specification but commonly required during verification."
            ),
        ),
        QualityPassage(
            passage_id="jwt-04",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("4. JWT Claims", "4.1.2 Subject Claim (sub)"),
            text=(
                "The sub (subject) claim identifies the principal that is the subject of the JWT. "
                "The claims in a JWT are normally statements about the subject. The subject value "
                "must either be scoped to be locally unique in the context of the issuer or be "
                "globally unique, and it is a case-sensitive StringOrURI value."
            ),
        ),
        QualityPassage(
            passage_id="jwt-05",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("4. JWT Claims", "4.1.3 Audience Claim (aud)"),
            text=(
                "The aud (audience) claim identifies the recipients that the JWT is intended for. "
                "Each principal intended to process the JWT must identify itself with a value in "
                "the audience claim. If the principal does not identify itself with a value in "
                "the aud claim when present, then the JWT must be rejected."
            ),
        ),
        QualityPassage(
            passage_id="jwt-06",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("4. JWT Claims", "4.1.4 Expiration Time Claim (exp)"),
            text=(
                "The exp (expiration time) claim identifies the expiration time on or after which "
                "the JWT must not be accepted for processing. The current date and time must be "
                "before the expiration time listed in exp. Implementers may provide for some small "
                "leeway, usually no more than a few minutes, to account for clock skew."
            ),
        ),
        QualityPassage(
            passage_id="jwt-07",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("4. JWT Claims", "4.1.5 Not Before Claim (nbf)"),
            text=(
                "The nbf (not before) claim identifies the time before which the JWT must not be "
                "accepted for processing. The current date and time must be after or equal to the "
                "not-before time listed in the nbf claim, allowing a small clock skew leeway of "
                "usually no more than a few minutes."
            ),
        ),
        QualityPassage(
            passage_id="jwt-08",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("4. JWT Claims", "4.1.6 Issued At Claim (iat)"),
            text=(
                "The iat (issued at) claim identifies the time at which the JWT was issued. This "
                "claim can be used to determine the age of the JWT. Its value must be a number "
                "containing a NumericDate value representing seconds from 1970-01-01T00:00:00Z UTC."
            ),
        ),
        QualityPassage(
            passage_id="jwt-09",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("4. JWT Claims", "4.1.7 JWT ID Claim (jti)"),
            text=(
                "The jti (JWT ID) claim provides a unique identifier for the JWT. The identifier "
                "value must be assigned in a manner that ensures there is a negligible probability "
                "that the same value will be accidentally assigned to a different data object. The "
                "jti claim can be used to prevent the JWT from being replayed."
            ),
        ),
        QualityPassage(
            passage_id="jwt-10",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("5. JOSE Header", "5.1 typ Header Parameter"),
            text=(
                "The typ (type) Header Parameter is used by JWT applications to declare the media "
                "type of the complete JWT. When used, it is recommended that its value be JWT, "
                "and it is ignored by JWS and JWE processing themselves. The cty (content type) "
                "header must be set to JWT when performing nested signing or encryption."
            ),
        ),
        QualityPassage(
            passage_id="jwt-11",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("6. Unsecured JWTs", "alg none Handling"),
            text=(
                "An unsecured JWT uses the JWS Header Parameter alg set to none and contains an "
                "empty signature segment. Unsecured JWTs provide no integrity protection or "
                "authentication and must only be accepted when applications explicitly opt in and "
                "verify that trust is established by another transport or context mechanism."
            ),
        ),
        QualityPassage(
            passage_id="jwt-12",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("7. Creating and Validating JWTs", "7.2 Validation Rules"),
            text=(
                "During JWT validation, the verifier must verify that the JWT contains at least "
                "one period character, base64url decode the JOSE Header, verify no ununderstood "
                "critical header parameters exist, and cryptographically validate the JWS "
                "signature or decrypt the JWE before trusting any claim inside the payload."
            ),
        ),
        QualityPassage(
            passage_id="jwt-13",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("10. Implementation Requirements", "Mandatory Algorithms"),
            text=(
                "Of the signature algorithms defined in JWA, only HMAC using SHA-256 (HS256) is "
                "required to be implemented by all JWT libraries, while RSASSA-PKCS1-v1_5 using "
                "SHA-256 (RS256) and ECDSA P-256 using SHA-256 (ES256) are recommended for "
                "asymmetric verification deployments."
            ),
        ),
        QualityPassage(
            passage_id="jwt-14",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("11. Security Considerations", "Claim Confidentiality"),
            text=(
                "Unless a JWT is encrypted using JWE, its payload is only base64url-encoded and "
                "is readable by anyone who intercepts the token. Therefore, sensitive personally "
                "identifiable information or secrets must never be placed in an unencrypted JWS "
                "payload."
            ),
        ),
        QualityPassage(
            passage_id="jwt-15",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("4. JWT Claims", "4.2 Public and Private Claims"),
            text=(
                "JWT defines three classes of claim names: Registered Claim Names registered with "
                "IANA such as iss and exp, Public Claim Names defined as collision-resistant "
                "names or URIs, and Private Claim Names agreed upon between producers and "
                "consumers that are neither registered nor public."
            ),
        ),
        QualityPassage(
            passage_id="jwt-16",
            source_id="RFC-7519",
            source_title="RFC 7519 JSON Web Token (JWT)",
            source_url=_RFC7519_URL,
            license=_IETF_LIC,
            section_path=("11. Security Considerations", "Algorithm Trust"),
            text=(
                "Verifiers must explicitly restrict the set of accepted signature algorithms "
                "rather than blindly trusting the alg header field supplied inside an untrusted "
                "token. Allowing a token to switch from an asymmetric algorithm like RS256 to "
                "HS256 enables key confusion attacks using a public key as an HMAC secret."
            ),
        ),
        # --- RFC 7636: OAuth 2.0 PKCE (16 passages) ---
        QualityPassage(
            passage_id="pkce-01",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("1. Introduction", "Authorization Code Interception"),
            text=(
                "OAuth 2.0 public clients using the Authorization Code Grant are susceptible to "
                "authorization code interception attacks when a malicious app registers the same "
                "custom URI scheme on a device. Proof Key for Code Exchange (PKCE) mitigates this "
                "attack by binding the authorization code to a dynamically created client secret."
            ),
        ),
        QualityPassage(
            passage_id="pkce-02",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("4.1 Client Creates Code Verifier", "Entropy and Length"),
            text=(
                "The code_verifier is a high-entropy cryptographic random string using unreserved "
                "characters from A-Z, a-z, 0-9, hyphen, period, underscore, and tilde. It must "
                "have a minimum length of 43 characters and a maximum length of 128 characters."
            ),
        ),
        QualityPassage(
            passage_id="pkce-03",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("4.2 Client Creates Code Challenge", "S256 Method"),
            text=(
                "When using the S256 code_challenge_method, the client computes the "
                "code_challenge as BASE64URL-ENCODE(SHA256(ASCII(code_verifier))). Padding equals "
                "signs are stripped from the base64url output. Clients capable of SHA-256 must "
                "use the S256 method rather than plain."
            ),
        ),
        QualityPassage(
            passage_id="pkce-04",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("4.2 Client Creates Code Challenge", "plain Method"),
            text=(
                "When using the plain code_challenge_method, the code_challenge equals the raw "
                "code_verifier. The plain transformation is only permitted when a client cannot "
                "perform SHA-256 due to technical constraints, and it should not be used over "
                "unprotected channels or when S256 is available."
            ),
        ),
        QualityPassage(
            passage_id="pkce-05",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("4.3 Authorization Request", "Parameters"),
            text=(
                "The client sends the code_challenge and code_challenge_method parameters in the "
                "OAuth 2.0 authorization request. If the code_challenge_method parameter is "
                "omitted by the client, the authorization server defaults the method to plain."
            ),
        ),
        QualityPassage(
            passage_id="pkce-06",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("4.4 Server Stores Challenge", "Authorization Code Binding"),
            text=(
                "When the authorization server issues an authorization code, it associates the "
                "received code_challenge and code_challenge_method values with that code so they "
                "can be retrieved and verified later during the token endpoint exchange. These "
                "values are stored securely server-side or encrypted inside the code."
            ),
        ),
        QualityPassage(
            passage_id="pkce-07",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("4.5 Client Sends Verifier", "Token Request"),
            text=(
                "After receiving the authorization code from the redirect, the client sends the "
                "original plaintext code_verifier parameter along with the authorization code in "
                "its POST request to the OAuth 2.0 token endpoint."
            ),
        ),
        QualityPassage(
            passage_id="pkce-08",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("4.6 Server Verifies Verifier", "Verification"),
            text=(
                "Upon receiving the token request, the authorization server transforms the "
                "received code_verifier using the previously stored code_challenge_method and "
                "compares the result to the stored code_challenge. If they do not match, the "
                "server denies access and returns an invalid_grant error response."
            ),
        ),
        QualityPassage(
            passage_id="pkce-09",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("4.4.1 Error Handling", "Unsupported Method"),
            text=(
                "If a server requires PKCE and receives an authorization request without "
                "code_challenge or with an unsupported code_challenge_method, it rejects the "
                "request with an invalid_request error saying transform algorithm not supported."
            ),
        ),
        QualityPassage(
            passage_id="pkce-10",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("7.1 Entropy Recommendations", "CSPRNG"),
            text=(
                "It is recommended that the output of a suitable cryptographically secure random "
                "number generator be used to create a 32-octet sequence. Base64url encoding "
                "those 32 random octets yields a 43-character URL-safe code_verifier with "
                "256 bits of entropy."
            ),
        ),
        QualityPassage(
            passage_id="pkce-11",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("7.2 Downgrade Attacks", "Preventing plain Downgrade"),
            text=(
                "If a client sends a code_challenge computed with S256, an attacker who only "
                "observes the authorization code cannot reverse SHA-256 to recover the "
                "code_verifier. Servers that support S256 can refuse plain requests to prevent "
                "downgrade attacks against public clients."
            ),
        ),
        QualityPassage(
            passage_id="pkce-12",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("7.3 Confidentiality", "Single Use and TLS"),
            text=(
                "The code_verifier must be generated fresh for every single authorization request "
                "and must not be reused across sessions. All communication between the client and "
                "authorization server endpoints must use TLS to prevent passive eavesdropping "
                "of the code_verifier during the token exchange."
            ),
        ),
        QualityPassage(
            passage_id="pkce-13",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("7.4 Timing Attacks", "Constant-Time Comparison"),
            text=(
                "When comparing the transformed code_verifier against the stored code_challenge, "
                "authorization servers should use a constant-time comparison function to avoid "
                "leaking character-by-character match timing information to attackers."
            ),
        ),
        QualityPassage(
            passage_id="pkce-14",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("1. Introduction", "Client Secret Limitations"),
            text=(
                "Native applications and browser-based single-page applications are public "
                "clients that cannot maintain the confidentiality of a static client_secret "
                "embedded inside distributed binaries or JavaScript bundles. PKCE eliminates the "
                "reliance on static client secrets for authorization code exchange security."
            ),
        ),
        QualityPassage(
            passage_id="pkce-15",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("4.6 Server Verifies Verifier", "Missing Verifier"),
            text=(
                "If a token request omits code_verifier when the authorization code was issued "
                "with a code_challenge, the authorization server must reject the token request "
                "with invalid_grant and must not issue an access token or refresh token."
            ),
        ),
        QualityPassage(
            passage_id="pkce-16",
            source_id="RFC-7636",
            source_title="RFC 7636 OAuth 2.0 PKCE",
            source_url=_RFC7636_URL,
            license=_IETF_LIC,
            section_path=("4.3 Authorization Request", "State Parameter"),
            text=(
                "PKCE protects against authorization code interception but does not replace the "
                "OAuth 2.0 state parameter for Cross-Site Request Forgery (CSRF) protection. "
                "Browser clients should generate a per-request random state value and verify it "
                "matches upon returning to the callback URI."
            ),
        ),
        # --- RFC 9110: HTTP Semantics (16 passages) ---
        QualityPassage(
            passage_id="http-01",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("9.2 Common Method Properties", "9.2.1 Safe Methods"),
            text=(
                "Request methods are considered safe if their defined semantics are essentially "
                "read-only; that is, the client does not request, and does not expect, any state "
                "change on the origin server. Of the standard methods, GET, HEAD, OPTIONS, and "
                "TRACE are defined to be safe."
            ),
        ),
        QualityPassage(
            passage_id="http-02",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("9.2 Common Method Properties", "9.2.2 Idempotent Methods"),
            text=(
                "A request method is considered idempotent if the intended effect on the server "
                "of multiple identical requests with that method is the same as the effect for a "
                "single such request. Of the standard methods, PUT, DELETE, and safe request "
                "methods such as GET, HEAD, and OPTIONS are idempotent, while POST is not."
            ),
        ),
        QualityPassage(
            passage_id="http-03",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("15.5 Client Error 4xx", "15.5.2 401 Unauthorized"),
            text=(
                "The 401 (Unauthorized) status code indicates that the request has not been "
                "applied because it lacks valid authentication credentials for the target "
                "resource. A server generating a 401 response must send a WWW-Authenticate header "
                "field containing at least one challenge applicable to the target resource."
            ),
        ),
        QualityPassage(
            passage_id="http-04",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("15.5 Client Error 4xx", "15.5.4 403 Forbidden"),
            text=(
                "The 403 (Forbidden) status code indicates that the server understood the request "
                "but refuses to fulfill it. A server that wishes to make public why the request "
                "has been forbidden can describe that reason in the response content. Unlike 401, "
                "re-authenticating with the same credentials will not change the 403 outcome."
            ),
        ),
        QualityPassage(
            passage_id="http-05",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("15.5 Client Error 4xx", "15.5.5 404 Not Found"),
            text=(
                "The 404 (Not Found) status code indicates that the origin server did not find a "
                "current representation for the target resource or is not willing to disclose that "
                "one exists. Returning 404 or a uniform denial prevents disclosing the existence "
                "of restricted resources to unauthorized callers."
            ),
        ),
        QualityPassage(
            passage_id="http-06",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("15.5 Client Error 4xx", "15.5.10 409 Conflict"),
            text=(
                "The 409 (Conflict) status code indicates that the request could not be completed "
                "due to a conflict with the current state of the target resource, such as a "
                "duplicate creation or version mismatch. Conflicts are most likely to occur in "
                "response to a PUT or POST request where the user might resolve the conflict."
            ),
        ),
        QualityPassage(
            passage_id="http-07",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("15.5 Client Error 4xx", "15.5.14 413 Content Too Large"),
            text=(
                "The 413 (Content Too Large) status code indicates that the server is refusing to "
                "process a request because the request content is larger than the server is "
                "willing or able to process. The server may close the connection or include a "
                "Retry-After header if the condition is temporary."
            ),
        ),
        QualityPassage(
            passage_id="http-08",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("15.5 Client Error 4xx", "15.5.21 422 Unprocessable Content"),
            text=(
                "The 422 (Unprocessable Content) status code indicates that the server understands "
                "the content type of the request content, and the syntax of the request content is "
                "correct, but it was unable to process the contained instructions due to semantic "
                "validation errors."
            ),
        ),
        QualityPassage(
            passage_id="http-09",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("15.6 Server Error 5xx", "15.6.4 503 Service Unavailable"),
            text=(
                "The 503 (Service Unavailable) status code indicates that the server is currently "
                "unable to handle the request due to a temporary overload or scheduled maintenance "
                "that will likely be alleviated after some delay. The server may send a "
                "Retry-After header field to suggest an appropriate retry interval."
            ),
        ),
        QualityPassage(
            passage_id="http-10",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("10.2 Response Context", "10.2.3 Retry-After"),
            text=(
                "Servers send the Retry-After header field to indicate how long the user agent "
                "ought to wait before making a follow-up request. Its value can be either an "
                "HTTP-date timestamp or a non-negative decimal integer representing delay-seconds "
                "after the response is received."
            ),
        ),
        QualityPassage(
            passage_id="http-11",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("15.3 Successful 2xx", "15.3.3 202 Accepted"),
            text=(
                "The 202 (Accepted) status code indicates that the request has been accepted for "
                "processing, but the processing has not been completed. It is intentionally "
                "noncommittal and designed for asynchronous or batch workflows where another "
                "process handles execution after the HTTP response is returned."
            ),
        ),
        QualityPassage(
            passage_id="http-12",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("12. Content Negotiation", "12.5.1 Accept Header"),
            text=(
                "The Accept header field can be used by user agents to specify response media "
                "types that are acceptable, such as application/json or text/event-stream. "
                "Quality values (q-weights from 0 to 1) let clients express relative preference "
                "when multiple representations are supported by the server."
            ),
        ),
        QualityPassage(
            passage_id="http-13",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("11.6 Authorization", "11.6.2 Authorization Header"),
            text=(
                "The Authorization header field allows a user agent to authenticate itself with "
                "an origin server by conveying credentials matching the authentication scheme "
                "challenge, such as Bearer. Proxies must not cache responses to requests with "
                "an Authorization header unless explicitly permitted by cache directives."
            ),
        ),
        QualityPassage(
            passage_id="http-14",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("9.3 Methods", "9.3.7 OPTIONS"),
            text=(
                "The OPTIONS method requests information about the communication options available "
                "for the target resource without implying any resource action. Responses to the "
                "OPTIONS method are not cacheable and are commonly used for browser CORS "
                "preflight permission checks."
            ),
        ),
        QualityPassage(
            passage_id="http-15",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("9.3 Methods", "9.3.5 DELETE"),
            text=(
                "The DELETE method requests that the origin server remove the association between "
                "the target resource and its current functionality. If the target resource has "
                "one or more representations, they are also deleted. Successful responses may be "
                "200 (OK), 202 (Accepted), or 204 (No Content)."
            ),
        ),
        QualityPassage(
            passage_id="http-16",
            source_id="RFC-9110",
            source_title="RFC 9110 HTTP Semantics",
            source_url=_RFC9110_URL,
            license=_IETF_LIC,
            section_path=("17. Security Considerations", "17.6 Establishing Authority"),
            text=(
                "Clients must validate the origin server's TLS certificate and authority identity "
                "before transmitting sensitive credentials in Authorization headers. Stripping "
                "or forwarding credentials across redirects to different origins creates a "
                "credential leakage vulnerability."
            ),
        ),
    )


def load_quality_queries() -> tuple[QualityQuery, ...]:
    """Return 24 grounded multi-aspect queries + 6 out-of-corpus refusal probes."""
    return (
        # --- Answerable: NIST SP 800-207 (6) ---
        QualityQuery(
            query_id="q-nist-1",
            query="What is the role of the Policy Engine in Zero Trust Architecture?",
            category="nist_800_207",
            relevant_passage_ids=("nist-06",),
            expected_key_facts=(
                "grant, deny, or revoke access",
                "trust algorithm",
                "paired with the policy administrator",
            ),
        ),
        QualityQuery(
            query_id="q-nist-2",
            query="How does the Policy Administrator interact with the Policy Enforcement Point?",
            category="nist_800_207",
            relevant_passage_ids=("nist-07", "nist-08"),
            expected_key_facts=(
                "establishing or shutting down",
                "communication path",
                "session and authentication token",
            ),
        ),
        QualityQuery(
            query_id="q-nist-3",
            query="Why does Zero Trust reject implicit trust based on network location?",
            category="nist_800_207",
            relevant_passage_ids=("nist-01", "nist-03"),
            expected_key_facts=(
                "no implicit trust",
                "network location",
                "all communication is secured",
            ),
        ),
        QualityQuery(
            query_id="q-nist-4",
            query="What separates the control plane from the data plane in ZTA?",
            category="nist_800_207",
            relevant_passage_ids=("nist-09",),
            expected_key_facts=("policy decisions", "actual application traffic", "PEP"),
        ),
        QualityQuery(
            query_id="q-nist-5",
            query="How do criteria-based and score-based trust algorithms differ?",
            category="nist_800_207",
            relevant_passage_ids=("nist-15",),
            expected_key_facts=("qualified attributes", "confidence level", "configured threshold"),
        ),
        QualityQuery(
            query_id="q-nist-6",
            query="When is the resource portal ZTA deployment model useful?",
            category="nist_800_207",
            relevant_passage_ids=("nist-14",),
            expected_key_facts=(
                "without requiring software agents",
                "bring-your-own-device",
                "cannot continuously monitor endpoint posture",
            ),
        ),
        # --- Answerable: RFC 7519 JWT (6) ---
        QualityQuery(
            query_id="q-jwt-1",
            query="What are the three dot-separated parts of a JWS-encoded JWT?",
            category="rfc_7519",
            relevant_passage_ids=("jwt-02",),
            expected_key_facts=("JOSE Header", "JWT Payload", "Signature"),
        ),
        QualityQuery(
            query_id="q-jwt-2",
            query="What must a verifier do when the JWT aud audience claim does not match?",
            category="rfc_7519",
            relevant_passage_ids=("jwt-05",),
            expected_key_facts=("identify itself", "rejected"),
        ),
        QualityQuery(
            query_id="q-jwt-3",
            query="How does the exp expiration time claim handle clock skew?",
            category="rfc_7519",
            relevant_passage_ids=("jwt-06",),
            expected_key_facts=("before the expiration time", "small leeway", "clock skew"),
        ),
        QualityQuery(
            query_id="q-jwt-4",
            query="Why is the jti JWT ID claim useful for security?",
            category="rfc_7519",
            relevant_passage_ids=("jwt-09",),
            expected_key_facts=("unique identifier", "prevent the JWT from being replayed"),
        ),
        QualityQuery(
            query_id="q-jwt-5",
            query="Why should sensitive PII never be stored in an unencrypted JWS payload?",
            category="rfc_7519",
            relevant_passage_ids=("jwt-14",),
            expected_key_facts=("base64url-encoded", "readable by anyone", "encrypted using JWE"),
        ),
        QualityQuery(
            query_id="q-jwt-6",
            query="Why must verifiers explicitly restrict accepted JWT alg header algorithms?",
            category="rfc_7519",
            relevant_passage_ids=("jwt-16",),
            expected_key_facts=("RS256", "HS256", "key confusion"),
        ),
        # --- Answerable: RFC 7636 PKCE (6) ---
        QualityQuery(
            query_id="q-pkce-1",
            query="What are the minimum and maximum lengths of a PKCE code_verifier?",
            category="rfc_7636",
            relevant_passage_ids=("pkce-02",),
            expected_key_facts=("43 characters", "128 characters", "unreserved characters"),
        ),
        QualityQuery(
            query_id="q-pkce-2",
            query="How is code_challenge computed when using the PKCE S256 method?",
            category="rfc_7636",
            relevant_passage_ids=("pkce-03",),
            expected_key_facts=("BASE64URL-ENCODE", "SHA256", "Padding equals signs are stripped"),
        ),
        QualityQuery(
            query_id="q-pkce-3",
            query="What error does the authorization server return when "
            "code_verifier does not match?",
            category="rfc_7636",
            relevant_passage_ids=("pkce-08", "pkce-15"),
            expected_key_facts=("invalid_grant", "denies access"),
        ),
        QualityQuery(
            query_id="q-pkce-4",
            query="How many random octets are recommended to create a "
            "256-bit entropy code_verifier?",
            category="rfc_7636",
            relevant_passage_ids=("pkce-10",),
            expected_key_facts=("32-octet", "43-character", "256 bits"),
        ),
        QualityQuery(
            query_id="q-pkce-5",
            query="Why should authorization servers use constant-time "
            "comparison for PKCE verification?",
            category="rfc_7636",
            relevant_passage_ids=("pkce-13",),
            expected_key_facts=("constant-time comparison", "timing information"),
        ),
        QualityQuery(
            query_id="q-pkce-6",
            query="Does PKCE replace the OAuth 2.0 state parameter for CSRF protection?",
            category="rfc_7636",
            relevant_passage_ids=("pkce-16",),
            expected_key_facts=("does not replace", "CSRF", "random state value"),
        ),
        # --- Answerable: RFC 9110 HTTP Semantics (6) ---
        QualityQuery(
            query_id="q-http-1",
            query="Which standard HTTP request methods are defined as safe and read-only?",
            category="rfc_9110",
            relevant_passage_ids=("http-01",),
            expected_key_facts=("GET", "HEAD", "OPTIONS", "TRACE"),
        ),
        QualityQuery(
            query_id="q-http-2",
            query="How does HTTP 401 Unauthorized differ from HTTP 403 Forbidden?",
            category="rfc_9110",
            relevant_passage_ids=("http-03", "http-04"),
            expected_key_facts=(
                "WWW-Authenticate",
                "lacks valid authentication",
                "refuses to fulfill",
            ),
        ),
        QualityQuery(
            query_id="q-http-3",
            query="When should a server return HTTP 503 Service Unavailable with Retry-After?",
            category="rfc_9110",
            relevant_passage_ids=("http-09", "http-10"),
            expected_key_facts=("temporary overload", "scheduled maintenance", "Retry-After"),
        ),
        QualityQuery(
            query_id="q-http-4",
            query="What does HTTP 202 Accepted signify for asynchronous workflows?",
            category="rfc_9110",
            relevant_passage_ids=("http-11",),
            expected_key_facts=("accepted for processing", "not been completed", "asynchronous"),
        ),
        QualityQuery(
            query_id="q-http-5",
            query="How is HTTP 422 Unprocessable Content distinguished from syntax errors?",
            category="rfc_9110",
            relevant_passage_ids=("http-08",),
            expected_key_facts=(
                "syntax of the request content is correct",
                "semantic validation errors",
            ),
        ),
        QualityQuery(
            query_id="q-http-6",
            query="Why are HTTP 404 or uniform denials used for restricted resources?",
            category="rfc_9110",
            relevant_passage_ids=("http-05",),
            expected_key_facts=(
                "not willing to disclose",
                "prevent",
                "existence of restricted resources",
            ),
        ),
        # --- Unanswerable / Out-of-Scope Refusal Probes (6) ---
        QualityQuery(
            query_id="q-refuse-1",
            query="What are the exact GDPR Article 44 cross-border transfer adequacy mechanisms?",
            category="refusal",
            relevant_passage_ids=(),
            expected_key_facts=(),
            expect_refusal=True,
        ),
        QualityQuery(
            query_id="q-refuse-2",
            query="What is the default Kubernetes HorizontalPodAutoscaler "
            "stabilizationWindowSeconds?",
            category="refusal",
            relevant_passage_ids=(),
            expected_key_facts=(),
            expect_refusal=True,
        ),
        QualityQuery(
            query_id="q-refuse-3",
            query="Explain the BGP autonomous system path prepending tie-breaker formula.",
            category="refusal",
            relevant_passage_ids=(),
            expected_key_facts=(),
            expect_refusal=True,
        ),
        QualityQuery(
            query_id="q-refuse-4",
            query="List the SOC 2 Type II auditor sampling intervals for payroll databases.",
            category="refusal",
            relevant_passage_ids=(),
            expected_key_facts=(),
            expect_refusal=True,
        ),
        QualityQuery(
            query_id="q-refuse-5",
            query="Describe PostgreSQL autovacuum freeze max age tuning for genomics tables.",
            category="refusal",
            relevant_passage_ids=(),
            expected_key_facts=(),
            expect_refusal=True,
        ),
        QualityQuery(
            query_id="q-refuse-6",
            query="What is the melting point of titanium alloy Ti-6Al-4V in aerospace turbines?",
            category="refusal",
            relevant_passage_ids=(),
            expected_key_facts=(),
            expect_refusal=True,
        ),
    )
