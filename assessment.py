"""Local-only context-aware rendering and browser security controls assessment."""
from engine import Rule, exact, main

TITLE = 'Cross-Site Scripting (XSS) Assessment Lab'
SCHEMA = {'render_context': str, 'untrusted_input': bool, 'contextual_encoding': bool, 'html_sanitized': bool, 'url_allowlisted': bool, 'safe_dom_api': bool, 'restrictive_csp': bool}
RULES = (
    Rule('XSS-01', 'Contextual output protection', 'High', 'Unsafe rendering of untrusted data may compromise browser-side trust.', 'Use context-appropriate output handling; sanitize approved rich HTML and validate URL destinations.'),
    Rule('XSS-02', 'DOM insertion control', 'High', 'Unsafe DOM insertion increases the chance that untrusted content is interpreted as markup or code.', 'Use safe DOM text and attribute operations and tightly reviewed rendering paths.'),
    Rule('XSS-03', 'Content Security Policy', 'Medium', 'Missing defense-in-depth can increase consequences if rendering controls fail.', 'Adopt a restrictive, tested Content Security Policy appropriate to the application.'),
)

def evaluate(observation: dict) -> dict[str, bool]:
    o = exact(observation, SCHEMA, "observation")
    if o["render_context"] not in {"text","attribute","rich-html","url"}:
        raise ValueError("unsupported rendering context")
    context=o["render_context"]
    protected=(o["html_sanitized"] if context=="rich-html" else
               o["contextual_encoding"] and o["url_allowlisted"] if context=="url" else
               o["contextual_encoding"])
    return {"XSS-01":not o["untrusted_input"] or protected,
            "XSS-02":not o["untrusted_input"] or o["safe_dom_api"],
            "XSS-03":o["restrictive_csp"]}

if __name__ == "__main__":
    raise SystemExit(main(RULES, evaluate, TITLE))
