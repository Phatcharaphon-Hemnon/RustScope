use crate::domain::Rule;

pub(super) struct Guidance<'a> {
    pub(super) title: &'a str,
    pub(super) impact: &'a str,
    pub(super) fix: &'a str,
    pub(super) retest: &'a str,
    pub(super) collect: &'a str,
}

pub(super) fn for_rule(rule: &Rule, pasted: bool) -> Guidance<'_> {
    let (title, impact, fix, expected, collect) = match rule.id {
        "A02-01" => (
            "Missing or incorrect nosniff",
            "A browser may interpret the download as a different content type.",
            "Configure the server, reverse proxy, or CDN serving the final download response to return X-Content-Type-Options: nosniff. Keep Content-Type accurate for the file.",
            "The final response for the same download URL includes X-Content-Type-Options: nosniff.",
            "Capture a successful final response from the same download URL and mark it as a download. Include X-Content-Type-Options if present, or confirm that the header list is complete.",
        ),
        "A02-02" => (
            "Missing or insufficient HSTS",
            "The browser may connect over HTTP before it receives a redirect to HTTPS.",
            "Set Strict-Transport-Security on the HTTPS response at the server or edge. For example, max-age=31536000 is one year. Choose a positive value that meets your configured policy.",
            "The same HTTPS resource returns a valid HSTS max-age that meets the policy.",
            "Collect a successful HTTPS response from the same resource, including Strict-Transport-Security if present. Confirm the header list is complete when it is absent.",
        ),
        "A02-05" => (
            "Framing protection needs attention",
            "A permissive policy can allow another site to embed the page and present its controls out of context.",
            "Set an enforced CSP frame-ancestors directive on the HTML response. Use frame-ancestors 'none' to block embedding or 'self' to limit it to the same origin. Use X-Frame-Options: DENY or SAMEORIGIN for the fallback where appropriate.",
            "The same HTML response has an enforced framing policy limited to the intended origins.",
            "Capture Content-Type, all enforced CSP fields, and any X-Frame-Options fields. Confirm the supported header list is complete when relying on X-Frame-Options.",
        ),
        "A02-06" => (
            "Sensitive response permits shared caching",
            "A shared cache could store and serve a response containing sensitive or account-specific data.",
            "Set Cache-Control: no-store where the server or CDN serves sensitive content. Remove directives granting shared cache storage. Cache-Control: private still permits storage in a private cache.",
            "The same sensitive response returns Cache-Control: no-store without directives granting shared cache storage.",
            "Specify whether the response is sensitive or authenticated and capture every Cache-Control field from that exact response.",
        ),
        "A03-01" => (
            "A dependency matches a RustSec advisory",
            "The resolved version falls within an advisory's affected range. Applicability to the running application depends on how the package is used.",
            "Update the direct dependency or the dependency that brings it in. Regenerate Cargo.lock and check that it resolves to a version outside the advisory's affected range.",
            "The fresh Cargo.lock for the same release workflow resolves the package outside the affected range.",
            "Supply the Cargo.lock for the release you assessed. Include the resolved version and source for the package.",
        ),
        "A03-02" => (
            "A dependency is listed as unmaintained",
            "The package may lack ongoing fixes and maintenance.",
            "Plan a migration to a maintained alternative or a maintained release outside the advisory's scope. Update the manifest and regenerate Cargo.lock.",
            "The updated Cargo.lock has no matching unmaintained notice for that package and version.",
            "Supply the release's Cargo.lock, including the affected package's version and source.",
        ),
        "A04-01" => (
            "Password form served over HTTP",
            "Someone on the network path could alter the form before the browser displays it.",
            "Serve the page containing the password form over HTTPS. Configure the server or edge to redirect HTTP to the HTTPS page before returning the form.",
            "The same password form is still present and the final document URL uses HTTPS.",
            "Rescan the page where the password form should appear. Confirm the scan can reach the HTML and that the form has a stable identifier.",
        ),
        "A04-02" => (
            "Form submits over HTTP",
            "A browser following an HTTP destination could send submitted data without transport encryption.",
            "Update the affected form's action or the submit control's formaction to an HTTPS endpoint. For example, use action=\"https://example.org/sign-in\" for the form and update any submit-button override that still points to HTTP.",
            "Rescan the same page and confirm the same form and every applicable submit destination resolve to HTTPS.",
            "Rescan a response containing the same identifiable password form and its submit controls. Supply the expected form ID when known and ensure all destinations can be resolved from the HTML.",
        ),
        "A04-03" => (
            "HTTPS page declares an HTTP script",
            "The browser may block the mixed-content script, or the script traffic may be exposed to changes in transit.",
            "Change the affected script src in the page template or build output to a supported HTTPS URL. Verify the script provider serves the same resource over HTTPS.",
            "The corresponding script declaration on the same HTTPS page resolves to HTTPS.",
            "Rescan the same HTTPS page with the script declaration present in the returned HTML.",
        ),
        "A08-04" => (
            "Script integrity metadata needs attention",
            "The browser may lack the declared digest it needs to validate a cross-origin script.",
            "Set a valid integrity attribute for the exact script bytes in the page template or build output, using a supported hash such as SHA-384. Configure cross-origin delivery as required.",
            "The same script declaration has well-formed integrity metadata under the same scan policy.",
            "Rescan the HTML containing the script with the same integrity policy enabled. This check inspects the declaration.",
        ),
        "X03-01" => (
            "Declared JavaScript version matches an advisory",
            "The declared version matches an advisory's affected range. The declaration alone does not show what ran.",
            "Update the script dependency and the URL or filename in the generated HTML to reference a version outside the advisory's affected range.",
            "The same script declaration identifies a comparable version outside the affected range.",
            "Rescan the page with the script declaration present and make its version identifiable in the declared URL or filename.",
        ),
        "X02-01" => (
            "Enforced script sources need attention",
            "An absent or broad script source policy gives the browser fewer restrictions on sources it may load.",
            "Set an enforced Content-Security-Policy on the HTML response. Replace wildcard and scheme-wide script sources with the origins or nonces the page needs. Review script-src-elem, script-src, and the default-src fallback together.",
            "The same HTML response declares an enforced restriction without the broad source reported here.",
            "Collect Content-Type and all Content-Security-Policy fields for the same HTML response. Include report-only fields separately and confirm whether the supported header list is complete.",
        ),
        "X02-02" => (
            "Referrer policy permits full cross-origin URLs",
            "Cross-origin requests may disclose the referring URL, including its path and query.",
            "Set Referrer-Policy on the response to a value such as strict-origin-when-cross-origin, or no-referrer if the site does not need referrers.",
            "The last recognized policy for the same response limits cross-origin referrers to the origin or suppresses them.",
            "Collect every Referrer-Policy field from the same response and preserve their order.",
        ),
        "X07-01" => (
            "Cookie attributes need attention",
            "A cookie can be rejected because its attributes conflict. A session cookie with missing protections can have weaker transport, script, or cross-site restrictions.",
            "Update the component that issues the affected cookie. Use HTTPS and set Secure and HttpOnly on session cookies. Choose an explicit SameSite value appropriate for your site. Cookies with SameSite=None also need Secure.",
            "The same response sets the intended attributes on the same cookie and no SameSite=None/Secure conflict is reported.",
            "Capture each Set-Cookie field on its own line. Replace cookie values with placeholders and provide the names of any session cookies you want checked.",
        ),
        _ => (
            rule.name,
            rule.impact,
            rule.remediation,
            rule.closure,
            rule.inputs,
        ),
    };
    Guidance {
        title,
        impact,
        fix,
        retest: expected,
        collect: if !pasted && matches!(rule.id, "A02-01" | "A02-02") {
            "Use Live Assessment on the same resource and policy. Make sure a successful final response is reachable by the collector."
        } else {
            collect
        },
    }
}
