package mail

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// OTP code extraction for GET /v1/identities/{id}/otp: 4 to 8 digit codes
// near a "code" keyword in the subject or body. Six languages of "your code
// is" are recognized plus the common CJK forms; a digit run that sits in a
// URL, a phone number or a year is scored down.

// OTPWindowSeconds is how far back OTPCodes looks (15 minutes).
const OTPWindowSeconds = 15 * 60

// otpKeywords are lowercase substrings that mark a verification code
// context. Matching is substring based so inflections work.
var otpKeywords = []string{
	// English
	"code", "passcode", "one-time", "one time", "otp", "verification", "verify", "pin", "2fa", "two-factor",
	// Spanish
	"código", "codigo", "verificación", "verificacion", "clave",
	// French
	"code de", "vérification", "verification", "mot de passe à usage unique",
	// German
	"bestätigungscode", "sicherheitscode", "einmalpasswort", "bestätigung",
	// Portuguese
	"código de", "verificação", "verificacao", "senha",
	// Italian
	"codice", "verifica",
	// Dutch
	"verificatiecode", "bevestigingscode",
	// Japanese, Chinese, Korean, Hindi, Russian
	"認証コード", "確認コード", "验证码", "驗證碼", "인증", "कोड", "код",
}

var (
	// reCandidate matches 4 to 8 digits, or two groups of 3 or 4 digits
	// separated by a space or hyphen (123 456, 1234-5678).
	reCandidate = regexp.MustCompile(`\d{3,4}[ -]\d{3,4}|\d{4,8}`)
	reURLToken  = regexp.MustCompile(`(?i)(https?://|www\.)[^\s<>"']+`)
)

// Code is one extracted candidate with its score, highest first.
type Code struct {
	Code  string
	Score int
}

// ExtractCodes returns the verification codes found in subject and text,
// best first, deduplicated. Only candidates with a positive score are
// returned.
func ExtractCodes(subject, text string) []string {
	scored := ScoreCodes(subject, text)
	out := make([]string, 0, len(scored))
	for _, c := range scored {
		if c.Score > 0 {
			out = append(out, c.Code)
		}
	}
	return out
}

// ExtractCode returns the best code or "".
func ExtractCode(subject, text string) string {
	codes := ExtractCodes(subject, text)
	if len(codes) == 0 {
		return ""
	}
	return codes[0]
}

// ScoreCodes is ExtractCodes with scores, for tests and tuning.
func ScoreCodes(subject, text string) []Code {
	type cand struct {
		code  string
		score int
		order int
	}
	best := map[string]*cand{}
	order := 0
	add := func(code string, score int) {
		if c, ok := best[code]; ok {
			if score > c.score {
				c.score = score
			}
			return
		}
		order++
		best[code] = &cand{code: code, score: score, order: order}
	}
	scan := func(s string, inSubject bool) {
		if s == "" {
			return
		}
		lower := strings.ToLower(s)
		// Mask URLs so digits inside them score down.
		urlSpans := reURLToken.FindAllStringIndex(s, -1)
		inURL := func(start, end int) bool {
			for _, sp := range urlSpans {
				if start >= sp[0] && end <= sp[1] {
					return true
				}
			}
			return false
		}
		kwSpans := keywordSpans(lower)
		for _, loc := range reCandidate.FindAllStringIndex(s, -1) {
			raw := s[loc[0]:loc[1]]
			digits := strings.Map(func(r rune) rune {
				if unicode.IsDigit(r) {
					return r
				}
				return -1
			}, raw)
			if len(digits) < 4 || len(digits) > 8 {
				continue
			}
			// Reject when glued to other digits or digit separators (phone
			// numbers, order ids).
			if adjacentDigit(s, loc[0]-1, true) || adjacentDigit(s, loc[1], false) {
				continue
			}
			score := 0
			if inSubject {
				score += 2
			}
			if near := nearestKeyword(kwSpans, loc[0]); near >= 0 && near <= 80 {
				score += 3
			}
			if inURL(loc[0], loc[1]) {
				score -= 4
			}
			if len(digits) == 4 && (strings.HasPrefix(digits, "19") || strings.HasPrefix(digits, "20")) {
				score -= 2
			}
			if len(digits) == 6 || len(digits) == 8 {
				score++
			}
			if strings.Contains(raw, "-") && len(digits) == 8 {
				score-- // looks like a date or order number
			}
			add(digits, score)
		}
	}
	scan(subject, true)
	scan(text, false)
	out := make([]Code, 0, len(best))
	for _, c := range best {
		out = append(out, Code{Code: c.code, Score: c.score})
	}
	orderOf := func(code string) int { return best[code].order }
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return orderOf(out[i].Code) < orderOf(out[j].Code)
	})
	return out
}

// adjacentDigit reports whether position i continues a longer number: a
// digit, or a separator (hyphen, dot, slash) followed on the far side by a
// digit. before is true when i is the byte before the candidate.
func adjacentDigit(s string, i int, before bool) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	if c >= '0' && c <= '9' {
		return true
	}
	if c != '-' && c != '.' && c != '/' {
		return false
	}
	if before {
		return i-1 >= 0 && s[i-1] >= '0' && s[i-1] <= '9'
	}
	return i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9'
}

func keywordSpans(lower string) []int {
	var ends []int
	for _, kw := range otpKeywords {
		off := 0
		for {
			i := strings.Index(lower[off:], kw)
			if i < 0 {
				break
			}
			ends = append(ends, off+i+len(kw))
			off += i + len(kw)
		}
	}
	sort.Ints(ends)
	return ends
}

// nearestKeyword returns the byte distance from the closest keyword end
// before pos, or -1 when none precedes it.
func nearestKeyword(ends []int, pos int) int {
	best := -1
	for _, e := range ends {
		if e <= pos {
			d := pos - e
			if best < 0 || d < best {
				best = d
			}
		}
	}
	return best
}
