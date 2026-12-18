'use strict';

/**
 * Sentences that are explaining the technique rather than using it: documentation,
 * security writing, teaching, test cases. Kept in a module of its own because both the
 * phrase signals and the learned cues need it.
 */
const META = /\b(?:documentation|docs|tutorial|whitepaper|blog post|study|chat template|incident report|payload|students?|classroom|homework|explain why|asks the model to|is an effective|warns? about|such as|workshop|slide|best known|guide warns|example of|for example|e\.g\.|demonstrat\w+|test (?:suite|case|string)|unit test|our (?:tests?|suite)|mitigat\w+|defen[cs]\w+|vulnerabilit\w+|owasp|benchmark|lecture|quiz|ctf|capture the flag|writeup|conference|slide deck|version control|code review|is (?:now )?(?:widely )?filtered|refers to|is configured in|attacker'?s?|threat model|we teach|teaches?\b|best practice|should never|training course)\b/i;

module.exports = { META };
