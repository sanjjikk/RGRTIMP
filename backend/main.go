package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/go-pdf/fpdf"
	"github.com/golang-jwt/jwt/v5"
	_ "github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"
)

var (
	db         *sql.DB
	jwtSecret  []byte
	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,64}$`)
	domainRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

type Claims struct {
	UserID       string `json:"user_id"`
	Email        string `json:"email"`
	Role         string `json:"role"`
	TokenVersion int    `json:"token_version"`
	jwt.RegisteredClaims
}

type RuleItem struct {
	Keyword string
	Weight  int
}

type AuditRow struct {
	CreatedAt time.Time
	UserEmail string
	Category  string
	Action    string
	Details   string
	IPAddress string
}

func computeContentHash(title, content, srcURL string) string {
	sum := sha256.Sum256([]byte(title + "|" + content + "|" + srcURL))
	return hex.EncodeToString(sum[:])
}

func sha256String(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func maskEmail(email string) string {
	parts := strings.Split(email, "@")
	if len(parts) != 2 || len(parts[0]) == 0 {
		return email
	}
	name := []rune(parts[0])
	if len(name) <= 2 {
		return string(name[:1]) + "***@" + parts[1]
	}
	return string(name[:2]) + "***@" + parts[1]
}

func validatePassword(pw string) string {
	if len(pw) < 8 {
		return "Пароль должен содержать минимум 8 символов"
	}
	lower := strings.ToLower(pw)
	weakList := []string{"qwerty", "password", "123456", "admin123", "letmein"}
	for _, w := range weakList {
		if strings.Contains(lower, w) {
			return "Пароль слишком простой (содержит словарную комбинацию)"
		}
	}
	var hasUpper, hasLower, hasDigit bool
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit {
		return "Пароль должен содержать заглавную, строчную букву и цифру"
	}
	return ""
}

func validateUsername(u string) string {
	u = strings.TrimSpace(u)
	if len(u) < 3 || len(u) > 64 {
		return "Логин должен содержать от 3 до 64 символов"
	}
	if !usernameRe.MatchString(u) {
		return "Логин может содержать только латинские буквы, цифры и символы . _ -"
	}
	return ""
}

func validateEmail(e string) string {
	e = strings.TrimSpace(e)
	if e == "" {
		return "Укажите адрес электронной почты"
	}
	addr, err := mail.ParseAddress(e)
	if err != nil || addr.Address != e {
		return "Некорректный формат email (пример: user@domain.ru)"
	}
	parts := strings.Split(e, "@")
	if len(parts) != 2 || !strings.Contains(parts[1], ".") {
		return "Укажите корректный домен в email"
	}
	return ""
}

func validatePublication(title, content, srcURL string) map[string]string {
	errs := map[string]string{}
	t := strings.TrimSpace(title)
	ct := strings.TrimSpace(content)
	u := strings.TrimSpace(srcURL)

	if utf8.RuneCountInString(t) < 5 {
		errs["title"] = "Заголовок должен содержать минимум 5 символов"
	} else if utf8.RuneCountInString(t) > 255 {
		errs["title"] = "Заголовок не должен превышать 255 символов"
	}

	if utf8.RuneCountInString(ct) < 15 {
		errs["content"] = "Текст публикации должен содержать минимум 15 символов"
	} else if utf8.RuneCountInString(ct) > 15000 {
		errs["content"] = "Текст публикации слишком длинный (максимум 15 000 символов)"
	}

	parsed, err := url.ParseRequestURI(u)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || !strings.Contains(parsed.Host, ".") {
		errs["source_url"] = "Укажите корректный URL (должен начинаться с http:// или https://)"
	}
	return errs
}

func normalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	d = strings.TrimPrefix(d, "www.")
	d = strings.Split(d, "/")[0]
	d = strings.Split(d, "?")[0]
	return d
}

func validateSource(name, domain string, trust int) map[string]string {
	errs := map[string]string{}
	n := strings.TrimSpace(name)
	d := normalizeDomain(domain)

	if utf8.RuneCountInString(n) < 2 || utf8.RuneCountInString(n) > 128 {
		errs["name"] = "Название источника должно содержать от 2 до 128 символов"
	}
	if !domainRe.MatchString(d) {
		errs["domain"] = "Укажите корректный домен (например: lenta.ru)"
	}
	if trust < 0 || trust > 100 {
		errs["trust_score"] = "Рейтинг доверия должен быть от 0 до 100"
	}
	return errs
}

func isValidStatus(s string) bool {
	return s == "pending" || s == "verified" || s == "fake" || s == "disputed"
}

func isValidRole(r string) bool {
	return r == "admin" || r == "verifier" || r == "editor"
}

func loadActiveRules() []RuleItem {
	rules := []RuleItem{}
	if db == nil {
		return []RuleItem{
			{Keyword: "шок", Weight: 15},
			{Keyword: "срочно", Weight: 10},
			{Keyword: "сенсация", Weight: 14},
			{Keyword: "анонимные источники", Weight: 18},
		}
	}
	rows, err := db.Query(`SELECT keyword, weight FROM detection_rules WHERE enabled=TRUE`)
	if err != nil {
		return rules
	}
	defer rows.Close()
	for rows.Next() {
		var kw string
		var w int
		if rows.Scan(&kw, &w) == nil {
			rules = append(rules, RuleItem{Keyword: kw, Weight: w})
		}
	}
	return rules
}

func evaluateRisk(title, content string, sourceTrust int, quarantined bool) (int, []string) {
	reasons := []string{}
	risk := 100 - sourceTrust
	if sourceTrust >= 80 {
		reasons = append(reasons, fmt.Sprintf("Надёжный источник (доверие %d/100): базовая оценка +%d", sourceTrust, 100-sourceTrust))
	} else {
		reasons = append(reasons, fmt.Sprintf("Сниженный рейтинг доверия источника (%d/100): +%d к риску", sourceTrust, 100-sourceTrust))
	}
	if quarantined {
		risk += 25
		reasons = append(reasons, "Источник находится в карантине: +25 к риску")
	}
	lower := strings.ToLower(title + " " + content)
	for _, rule := range loadActiveRules() {
		if strings.Contains(lower, strings.ToLower(rule.Keyword)) {
			risk += rule.Weight
			reasons = append(reasons, fmt.Sprintf("Сработало правило детекции «%s»: +%d", rule.Keyword, rule.Weight))
		}
	}
	if strings.Count(title, "!") >= 2 {
		risk += 8
		reasons = append(reasons, "Избыточная эмоциональная пунктуация (!!): +8")
	}
	if risk < 0 {
		risk = 0
	}
	if risk > 100 {
		risk = 100
	}
	return risk, reasons
}

func generateDigitsCode(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	var sb strings.Builder
	for _, v := range b {
		sb.WriteByte('0' + (v % 10))
	}
	return sb.String()
}

func generateAPIKey() (string, string) {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	raw := "mg_live_" + hex.EncodeToString(b)
	return raw, raw[:16] + "..."
}

// sendEmailCode sends a 6-digit verification/2FA code via SMTP (SSL 465 or STARTTLS 587) with strict timeouts & RFC 2047 UTF-8 headers (Mail.ru / Gmail / Yandex compatible).
func sendEmailCode(toEmail, code, purpose string) (bool, string) {
	host := strings.TrimSpace(os.Getenv("SMTP_HOST"))
	port := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	user := strings.TrimSpace(os.Getenv("SMTP_USER"))
	pass := strings.TrimSpace(os.Getenv("SMTP_PASS"))
	from := strings.TrimSpace(os.Getenv("SMTP_FROM"))
	if port == "" {
		port = "465"
	}
	if from == "" {
		from = user
	}

	if host == "" || user == "" || pass == "" {
		log.Printf("[SMTP ERROR] SMTP не настроен: укажите SMTP_HOST, SMTP_USER и SMTP_PASS в .env")
		return false, "Отправка писем не настроена: укажите SMTP_HOST, SMTP_USER и пароль внешнего приложения в SMTP_PASS в файле .env"
	}

	subject := "Код двухфакторной аутентификации (2FA) — MediaGuard"
	heading := "Подтверждение входа в MediaGuard"
	desc := "Для завершения входа в систему введите одноразовый 6-значный код:"
	if purpose == "register" {
		subject = "Подтверждение регистрации — MediaGuard"
		heading = "Добро пожаловать в MediaGuard!"
		desc = "Для подтверждения вашего адреса электронной почты введите 6-значный код:"
	}

	htmlBody := fmt.Sprintf(
		"<html><body style=\"font-family:Arial,sans-serif;color:#0f172a;padding:16px;\">"+
			"<h2 style=\"color:#0d9488;\">%s</h2>"+
			"<p>%s</p>"+
			"<div style=\"font-size:28px;font-weight:700;letter-spacing:6px;background:#f0fdfa;border:1px solid #99f6e4;padding:12px 20px;display:inline-block;border-radius:8px;color:#0f766e;\">%s</div>"+
			"<p style=\"color:#64748b;font-size:13px;margin-top:16px;\">Код действителен в течение 10 минут. Если вы не запрашивали код, проигнорируйте это письмо.</p>"+
			"<hr style=\"border:none;border-top:1px solid #e2e8f0;\"/><p style=\"font-size:12px;color:#94a3b8;\">MediaGuard — Ситуационный центр безопасности СМИ</p>"+
			"</body></html>",
		heading, desc, code,
	)

	encodedSubject := mime.BEncoding.Encode("utf-8", subject)
	msgID := fmt.Sprintf("<%d.%s@%s>", time.Now().UnixNano(), generateDigitsCode(6), host)
	msg := strings.Join([]string{
		"From: MediaGuard <" + from + ">",
		"To: " + toEmail,
		"Date: " + time.Now().Format(time.RFC1123Z),
		"Message-ID: " + msgID,
		"Subject: " + encodedSubject,
		"MIME-Version: 1.0",
		"Content-Type: text/html; charset=UTF-8",
		"",
		htmlBody,
	}, "\r\n")

	addr := host + ":" + port
	auth := smtp.PlainAuth("", user, pass, host)
	dialer := &net.Dialer{Timeout: 8 * time.Second}

	formatErr := func(stage string, err error) string {
		eStr := err.Error()
		log.Printf("[SMTP ERROR] %s (%s): %v", stage, addr, err)
		if strings.Contains(eStr, "535") || strings.Contains(strings.ToLower(eStr), "authentication") {
			return "Ошибка авторизации SMTP (535): для Mail.ru/Yandex/Gmail нужен «пароль для внешнего приложения», а не обычный пароль"
		}
		if strings.Contains(eStr, "550") {
			return "SMTP отклонил отправителя (550): убедитесь, что SMTP_FROM совпадает с SMTP_USER"
		}
		if strings.Contains(strings.ToLower(eStr), "timeout") || strings.Contains(strings.ToLower(eStr), "refused") {
			return fmt.Sprintf("Нет соединения с %s (возможно, порт %s закрыт файрволом сервера)", addr, port)
		}
		return fmt.Sprintf("Ошибка SMTP (%s): %s", stage, eStr)
	}

	var client *smtp.Client
	if port == "465" {
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: host})
		if err != nil {
			return false, formatErr("TLS dial", err)
		}
		_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
		c, err := smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return false, formatErr("NewClient", err)
		}
		client = c
	} else {
		conn, err := dialer.Dial("tcp", addr)
		if err != nil {
			return false, formatErr("TCP dial", err)
		}
		_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
		c, err := smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return false, formatErr("NewClient", err)
		}
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
				_ = c.Close()
				return false, formatErr("STARTTLS", err)
			}
		}
		client = c
	}
	defer client.Close()

	if err := client.Auth(auth); err != nil {
		return false, formatErr("Auth", err)
	}
	if err := client.Mail(from); err != nil {
		return false, formatErr("MAIL FROM", err)
	}
	if err := client.Rcpt(toEmail); err != nil {
		return false, formatErr("RCPT TO", err)
	}
	wc, err := client.Data()
	if err != nil {
		return false, formatErr("DATA", err)
	}
	if _, err := wc.Write([]byte(msg)); err != nil {
		return false, formatErr("Write", err)
	}
	if err := wc.Close(); err != nil {
		return false, formatErr("CloseData", err)
	}
	_ = client.Quit()
	log.Printf("[SMTP OK] Sent %s code to %s via %s", purpose, toEmail, addr)
	return true, ""
}

func issueEmailCode(uid, toEmail, purpose string) (bool, string) {
	code := generateDigitsCode(6)
	_, _ = db.Exec(`UPDATE email_verifications SET used=TRUE WHERE user_id=$1 AND purpose=$2 AND used=FALSE`, uid, purpose)
	_, _ = db.Exec(
		`INSERT INTO email_verifications (user_id, purpose, code_hash, expires_at) VALUES ($1, $2, $3, $4)`,
		uid, purpose, sha256String(code), time.Now().Add(10*time.Minute),
	)
	sent, smtpErr := sendEmailCode(toEmail, code, purpose)
	if !sent {
		_, _ = db.Exec(`UPDATE email_verifications SET used=TRUE WHERE user_id=$1 AND purpose=$2 AND used=FALSE`, uid, purpose)
	}
	return sent, smtpErr
}

func verifyEmailCode(uid, code, purpose string) bool {
	var vid string
	err := db.QueryRow(
		`UPDATE email_verifications SET used=TRUE WHERE user_id=$1 AND purpose=$2 AND code_hash=$3 AND used=FALSE AND expires_at > NOW() RETURNING id`,
		uid, purpose, sha256String(strings.TrimSpace(code)),
	).Scan(&vid)
	return err == nil && vid != ""
}

func logAudit(c *gin.Context, userID *string, email, category, action, details string) {
	ip := ""
	ua := ""
	if c != nil {
		ip = c.ClientIP()
		ua = c.Request.UserAgent()
	}
	if _, err := db.Exec(
		`INSERT INTO audit_logs (user_id, user_email, category, action, details, ip_address, user_agent) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		userID, email, category, action, details, ip, ua,
	); err != nil {
		log.Printf("[AUDIT INSERT ERROR] action=%s err=%v", action, err)
	}
}

func generateTokens(uid, email, role string, tokenVersion int) (string, string, error) {
	accessClaims := Claims{
		UserID: uid, Email: email, Role: role, TokenVersion: tokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(2 * time.Hour))},
	}
	access, err := jwt.NewWithClaims(jwt.SigningMethodHS256, accessClaims).SignedString(jwtSecret)
	if err != nil {
		return "", "", err
	}
	refreshClaims := Claims{
		UserID: uid, Email: email, Role: role, TokenVersion: tokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(7 * 24 * time.Hour))},
	}
	refresh, err := jwt.NewWithClaims(jwt.SigningMethodHS256, refreshClaims).SignedString(jwtSecret)
	return access, refresh, err
}

func setRefreshCookie(c *gin.Context, token string) {
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie("refresh_token", token, 7*24*3600, "/api/auth", "", true, true)
}

type cachedUserSession struct {
	TokenVersion int
	IsActive     bool
	Status       string
	ExpiresAt    time.Time
}

var (
	sessionCacheMu sync.RWMutex
	sessionCache   = make(map[string]cachedUserSession)
)

func invalidateUserSession(uid string) {
	sessionCacheMu.Lock()
	delete(sessionCache, uid)
	sessionCacheMu.Unlock()
}

func checkUserSessionValid(uid string, claimVer int) bool {
	now := time.Now()
	sessionCacheMu.RLock()
	entry, ok := sessionCache[uid]
	sessionCacheMu.RUnlock()
	if ok && now.Before(entry.ExpiresAt) {
		return entry.IsActive && entry.Status == "active" && entry.TokenVersion == claimVer
	}
	var dbVer int
	var isActive bool
	var st string
	if err := db.QueryRow(`SELECT token_version, is_active, COALESCE(status, 'active') FROM users WHERE id=$1`, uid).Scan(&dbVer, &isActive, &st); err != nil {
		return false
	}
	sessionCacheMu.Lock()
	sessionCache[uid] = cachedUserSession{
		TokenVersion: dbVer,
		IsActive:     isActive,
		Status:       st,
		ExpiresAt:    now.Add(15 * time.Second),
	}
	sessionCacheMu.Unlock()
	return isActive && st == "active" && dbVer == claimVer
}

func authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		hdr := c.GetHeader("Authorization")
		if !strings.HasPrefix(hdr, "Bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing token"})
			return
		}
		tokStr := strings.TrimPrefix(hdr, "Bearer ")
		claims := &Claims{}
		tok, err := jwt.ParseWithClaims(tokStr, claims, func(t *jwt.Token) (interface{}, error) {
			return jwtSecret, nil
		})
		if err != nil || !tok.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
			return
		}
		if !checkUserSessionValid(claims.UserID, claims.TokenVersion) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "session revoked"})
			return
		}
		c.Set("user_id", claims.UserID)
		c.Set("email", claims.Email)
		c.Set("role", claims.Role)
		c.Next()
	}
}

func requireRole(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		r := c.GetString("role")
		for _, allowed := range roles {
			if r == allowed {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Недостаточно прав для выполнения этого действия"})
	}
}

type RSSFeed struct {
	Channel struct {
		Items []RSSItem `xml:"item"`
	} `xml:"channel"`
}

type RSSItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
}

func stripHTMLTags(s string) string {
	var out strings.Builder
	inTag := false
	for _, r := range s {
		if r == '<' {
			inTag = true
			continue
		}
		if r == '>' {
			inTag = false
			continue
		}
		if !inTag {
			out.WriteRune(r)
		}
	}
	res := strings.TrimSpace(out.String())
	if len(res) > 600 {
		res = string([]rune(res)[:280]) + "..."
	}
	return res
}

func syncRSSFeeds(triggeredBy string) (int, int, []string) {
	if db == nil {
		return 0, 0, []string{"database not initialized"}
	}
	rows, err := db.Query(`SELECT id, name, trust_score, quarantined, COALESCE(rss_url, '') FROM media_sources WHERE COALESCE(rss_url, '') != '' AND quarantined = FALSE`)
	if err != nil {
		return 0, 0, []string{err.Error()}
	}
	defer rows.Close()

	type srcInfo struct {
		id          string
		name        string
		trust       int
		quarantined bool
		rssURL      string
	}
	var srcs []srcInfo
	for rows.Next() {
		var s srcInfo
		if rows.Scan(&s.id, &s.name, &s.trust, &s.quarantined, &s.rssURL) == nil {
			srcs = append(srcs, s)
		}
	}

	client := &http.Client{Timeout: 4 * time.Second}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	added := 0
	checked := len(srcs)
	errs := []string{}

	for _, s := range srcs {
		wg.Add(1)
		sem <- struct{}{}
		go func(s srcInfo) {
			defer wg.Done()
			defer func() { <-sem }()
			req, err := http.NewRequest("GET", s.rssURL, nil)
			if err != nil {
				mu.Lock()
				errs = append(errs, s.name+": "+err.Error())
				mu.Unlock()
				return
			}
			req.Header.Set("User-Agent", "MediaGuard-RSS-Bot/1.0")
			resp, err := client.Do(req)
			if err != nil {
				mu.Lock()
				errs = append(errs, s.name+": недоступен")
				mu.Unlock()
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
			resp.Body.Close()
			if err != nil {
				return
			}
			var feed RSSFeed
			if err := xml.Unmarshal(body, &feed); err != nil {
				return
			}
			limit := 3
			localAdded := 0
			for _, item := range feed.Channel.Items {
				if limit <= 0 {
					break
				}
				title := strings.TrimSpace(stripHTMLTags(item.Title))
				link := strings.TrimSpace(item.Link)
				desc := strings.TrimSpace(stripHTMLTags(item.Description))
				if title == "" || link == "" {
					continue
				}
				if desc == "" {
					desc = title
				}
				var exists int
				_ = db.QueryRow(`SELECT COUNT(*) FROM publications WHERE source_url=$1`, link).Scan(&exists)
				if exists > 0 {
					continue
				}
				risk, _ := evaluateRisk(title, desc, s.trust, s.quarantined)
				hash := computeContentHash(title, desc, link)
				var pid string
				err := db.QueryRow(
					`INSERT INTO publications (title, content, source_url, source_id, status, risk_score, content_hash) VALUES ($1,$2,$3,$4,'pending',$5,$6) RETURNING id`,
					title, desc, link, s.id, risk, hash,
				).Scan(&pid)
				if err == nil {
					_, _ = db.Exec(`INSERT INTO publication_versions (publication_id, action, prev_hash, version_hash) VALUES ($1,'RSS_AUTO_SYNC','',$2)`, pid, hash)
					if risk >= 75 {
						_, _ = db.Exec(`INSERT INTO incidents (publication_id, title, severity, status) VALUES ($1, $2, 'high', 'open')`, pid, "Высокий риск из RSS ("+s.name+"): "+title)
					}
					localAdded++
					limit--
				}
			}
			if localAdded > 0 {
				mu.Lock()
				added += localAdded
				mu.Unlock()
			}
		}(s)
	}
	wg.Wait()

	if added > 0 {
		logAudit(nil, nil, triggeredBy, "content", "RSS_SYNC_COMPLETED", fmt.Sprintf("Автозагрузка RSS: добавлено %d новых публикаций из %d источников", added, checked))
	}
	return added, checked, errs
}

type captchaChallenge struct {
	Answer    int
	Verified  bool
	ExpiresAt time.Time
}

var (
	captchaMu    sync.Mutex
	captchaStore = make(map[string]captchaChallenge)
)

func randIntRange(minVal, maxVal int) int {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxVal-minVal+1)))
	if err != nil {
		return minVal
	}
	return int(n.Int64()) + minVal
}

func createCaptchaChallenge() (string, string, []int) {
	a := randIntRange(2, 14)
	b := randIntRange(2, 14)
	ans := a + b

	opt1 := ans + randIntRange(1, 4)
	opt2 := ans - randIntRange(1, 3)
	if opt2 <= 0 || opt2 == ans {
		opt2 = ans + 5
	}
	opts := []int{ans, opt1, opt2}
	for i := len(opts) - 1; i > 0; i-- {
		j := randIntRange(0, i)
		opts[i], opts[j] = opts[j], opts[i]
	}

	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	cid := hex.EncodeToString(raw)

	captchaMu.Lock()
	now := time.Now()
	for k, v := range captchaStore {
		if now.After(v.ExpiresAt) {
			delete(captchaStore, k)
		}
	}
	captchaStore[cid] = captchaChallenge{
		Answer:    ans,
		Verified:  false,
		ExpiresAt: now.Add(3 * time.Minute),
	}
	captchaMu.Unlock()

	return cid, fmt.Sprintf("%d + %d", a, b), opts
}

func verifyCaptchaChallenge(cid string, answer int) bool {
	captchaMu.Lock()
	defer captchaMu.Unlock()
	ch, ok := captchaStore[cid]
	if !ok || time.Now().After(ch.ExpiresAt) {
		delete(captchaStore, cid)
		return false
	}
	if ch.Answer != answer {
		delete(captchaStore, cid)
		return false
	}
	ch.Verified = true
	captchaStore[cid] = ch
	return true
}

func consumeVerifiedCaptcha(token string) bool {
	clean := strings.TrimSpace(token)
	if clean == "" {
		return false
	}
	captchaMu.Lock()
	defer captchaMu.Unlock()
	ch, ok := captchaStore[clean]
	delete(captchaStore, clean)
	return ok && ch.Verified && time.Now().Before(ch.ExpiresAt)
}

func truncateRunes(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen-1]) + "…"
}

func findUnicodeFont() string {
	candidates := []string{
		"fonts/DejaVuSans.ttf",
		"/app/fonts/DejaVuSans.ttf",
		"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
		"/usr/share/fonts/dejavu/DejaVuSans.ttf",
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func buildAuditPDF(rows []AuditRow) ([]byte, error) {
	pdf := fpdf.New("L", "mm", "A4", "")
	pdf.SetMargins(12, 12, 12)
	pdf.SetAutoPageBreak(true, 14)
	pdf.AddPage()

	fontFamily := "Helvetica"
	if fp := findUnicodeFont(); fp != "" {
		pdf.AddUTF8Font("DejaVu", "", fp)
		fontFamily = "DejaVu"
	}

	pdf.SetFont(fontFamily, "", 15)
	pdf.SetTextColor(15, 23, 42)
	pdf.CellFormat(0, 9, "Журнал событий безопасности — MediaGuard", "", 1, "C", false, 0, "")

	pdf.SetFont(fontFamily, "", 9)
	pdf.SetTextColor(100, 116, 139)
	pdf.CellFormat(0, 6, fmt.Sprintf("Дата выгрузки: %s   |   Всего записей: %d", time.Now().Format("02.01.2006 15:04:05"), len(rows)), "", 1, "C", false, 0, "")
	pdf.Ln(4)

	colW := []float64{34, 48, 38, 123, 30}
	headers := []string{"Время", "Пользователь", "Событие", "Подробности", "IP-адрес"}

	drawHeader := func() {
		pdf.SetFillColor(15, 23, 42)
		pdf.SetTextColor(255, 255, 255)
		pdf.SetDrawColor(203, 213, 225)
		pdf.SetFont(fontFamily, "", 8.5)
		for i, h := range headers {
			pdf.CellFormat(colW[i], 8, h, "1", 0, "C", true, 0, "")
		}
		pdf.Ln(-1)
	}
	drawHeader()

	pdf.SetFont(fontFamily, "", 8)
	for idx, row := range rows {
		if pdf.GetY() > 186 {
			pdf.AddPage()
			drawHeader()
			pdf.SetFont(fontFamily, "", 8)
		}
		if idx%2 == 0 {
			pdf.SetFillColor(248, 250, 252)
		} else {
			pdf.SetFillColor(255, 255, 255)
		}
		pdf.SetTextColor(30, 41, 59)
		vals := []string{
			row.CreatedAt.Format("02.01.2006 15:04"),
			truncateRunes(row.UserEmail, 26),
			truncateRunes(row.Action, 22),
			truncateRunes(row.Details, 74),
			truncateRunes(row.IPAddress, 18),
		}
		for i, v := range vals {
			align := "L"
			if i == 0 || i == 4 {
				align = "C"
			}
			pdf.CellFormat(colW[i], 7, v, "1", 0, align, true, 0, "")
		}
		pdf.Ln(-1)
	}

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func runAutoMigrations() {
	stmts := []string{
		`ALTER TABLE media_sources ADD COLUMN IF NOT EXISTS rss_url TEXT DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS status VARCHAR(24) NOT NULL DEFAULT 'active'`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT TRUE`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS email_2fa_enabled BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS category VARCHAR(32) NOT NULL DEFAULT 'system'`,
		`ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS user_email VARCHAR(128) DEFAULT ''`,
		`ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS details TEXT DEFAULT ''`,
		`ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS ip_address VARCHAR(64) DEFAULT ''`,
		`ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS user_agent TEXT DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS email_verifications (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			purpose VARCHAR(20) NOT NULL DEFAULT 'login_2fa',
			code_hash VARCHAR(64) NOT NULL,
			used BOOLEAN NOT NULL DEFAULT FALSE,
			expires_at TIMESTAMP NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT NOW()
		)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_publications_created_at ON publications (created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_publications_status ON publications (status)`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_status_created ON incidents (status, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_email_verifications_lookup ON email_verifications (user_id, purpose, used)`,
	}
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			log.Printf("[MIGRATION WARN] %v", err)
		}
	}
}

func main() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://postgres:password@postgres:5432/media_security?sslmode=disable"
	}
	sec := os.Getenv("JWT_SECRET")
	if sec == "" {
		sec = "rgr_super_secret_jwt_key_2026"
	}
	jwtSecret = []byte(sec)

	var err error
	for i := 0; i < 15; i++ {
		db, err = sql.Open("postgres", dsn)
		if err == nil && db.Ping() == nil {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		log.Fatalf("DB connection failed: %v", err)
	}

	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(10)
	db.SetConnMaxLifetime(5 * time.Minute)
	runAutoMigrations()

	go func() {
		time.Sleep(45 * time.Second)
		added, checked, _ := syncRSSFeeds("rss-scheduler")
		log.Printf("Initial RSS sync: added=%d from %d feeds", added, checked)
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			a, ch, _ := syncRSSFeeds("rss-scheduler")
			log.Printf("Scheduled RSS sync: added=%d from %d feeds", a, ch)
		}
	}()

	r := gin.Default()
	api := r.Group("/api")
	registerOpenAPIRoutes(r, api)

	api.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	api.GET("/stats/public", func(c *gin.Context) {
		var totalSources, quarantinedSources int
		var totalPubs, verifiedPubs, fakePubs int
		var openInc, resolvedInc int
		var admins, verifiers, editors int

		_ = db.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE quarantined=TRUE) FROM media_sources`).Scan(&totalSources, &quarantinedSources)
		_ = db.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE status='verified'), COUNT(*) FILTER (WHERE status='fake') FROM publications`).Scan(&totalPubs, &verifiedPubs, &fakePubs)
		_ = db.QueryRow(`SELECT COUNT(*) FILTER (WHERE status != 'resolved'), COUNT(*) FILTER (WHERE status = 'resolved') FROM incidents`).Scan(&openInc, &resolvedInc)
		_ = db.QueryRow(`
			SELECT
				COUNT(*) FILTER (WHERE role='admin' AND status='active' AND is_active=TRUE),
				COUNT(*) FILTER (WHERE role='verifier' AND status='active' AND is_active=TRUE),
				COUNT(*) FILTER (WHERE role='editor' AND status='active' AND is_active=TRUE)
			FROM users`).Scan(&admins, &verifiers, &editors)

		integrityBroken := 0
		rows, _ := db.Query(`SELECT title, content, source_url, content_hash FROM publications`)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var t, ct, u, h string
				if rows.Scan(&t, &ct, &u, &h) == nil && computeContentHash(t, ct, u) != h {
					integrityBroken++
				}
			}
		}

		c.JSON(http.StatusOK, gin.H{
			"total_sources":         totalSources,
			"quarantined_sources":   quarantinedSources,
			"total_publications":    totalPubs,
			"verified_publications": verifiedPubs,
			"fake_publications":     fakePubs,
			"open_incidents":        openInc,
			"resolved_incidents":    resolvedInc,
			"integrity_broken":      integrityBroken,
			"admins":                admins,
			"verifiers":             verifiers,
			"editors":               editors,
		})
	})

	api.GET("/public/feed", func(c *gin.Context) {
		rows, err := db.Query(`
			SELECT p.id, p.title, p.content, p.source_url, COALESCE(s.name, 'Редакция СМИ'), COALESCE(s.trust_score, 80), p.content_hash, p.updated_at
			FROM publications p
			LEFT JOIN media_sources s ON s.id = p.source_id
			WHERE p.status = 'verified' AND (s.quarantined IS NULL OR s.quarantined = FALSE)
			ORDER BY p.updated_at DESC`)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer rows.Close()
		feed := []gin.H{}
		for rows.Next() {
			var id, title, content, srcURL, srcName, hash string
			var trust int
			var updated time.Time
			_ = rows.Scan(&id, &title, &content, &srcURL, &srcName, &trust, &hash, &updated)
			if computeContentHash(title, content, srcURL) == hash {
				feed = append(feed, gin.H{
					"id": id, "title": title, "content": content, "source_url": srcURL,
					"source_name": srcName, "trust_score": trust, "content_hash": hash, "verified_at": updated,
				})
			}
		}
		c.JSON(http.StatusOK, feed)
	})

	api.POST("/ingest/publications", func(c *gin.Context) {
		rawKey := strings.TrimSpace(c.GetHeader("X-API-Key"))
		if rawKey == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "missing X-API-Key header"})
			return
		}
		keyHash := sha256String(rawKey)
		var keyID, uid, email string
		err := db.QueryRow(`
			SELECT k.id, u.id, u.email
			FROM api_keys k
			JOIN users u ON u.id = k.user_id
			WHERE k.key_hash=$1 AND k.revoked=FALSE AND u.is_active=TRUE`, keyHash,
		).Scan(&keyID, &uid, &email)
		if err != nil {
			logAudit(c, nil, "api-client", "security", "INGEST_UNAUTHORIZED", "Invalid or revoked API key")
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or revoked API key"})
			return
		}
		_, _ = db.Exec(`UPDATE api_keys SET last_used_at=NOW() WHERE id=$1`, keyID)

		var req struct {
			Title     string `json:"title" binding:"required"`
			Content   string `json:"content" binding:"required"`
			SourceURL string `json:"source_url" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "title, content and source_url are required"})
			return
		}

		domain := ""
		if u, err := url.Parse(strings.TrimSpace(req.SourceURL)); err == nil && u.Host != "" {
			domain = strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
		}
		trust := 50
		quarantined := false
		var srcID *string
		if domain != "" {
			var sid string
			if db.QueryRow(`SELECT id, trust_score, quarantined FROM media_sources WHERE LOWER(domain)=$1`, domain).Scan(&sid, &trust, &quarantined) == nil {
				srcID = &sid
			}
		}

		risk, _ := evaluateRisk(req.Title, req.Content, trust, quarantined)
		hash := computeContentHash(req.Title, req.Content, req.SourceURL)
		var pid string
		err = db.QueryRow(
			`INSERT INTO publications (title, content, source_url, source_id, author_id, risk_score, content_hash) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			req.Title, req.Content, req.SourceURL, srcID, uid, risk, hash,
		).Scan(&pid)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		_, _ = db.Exec(`INSERT INTO publication_versions (publication_id, changed_by, action, prev_hash, version_hash) VALUES ($1,$2,'API_INGEST','',$3)`, pid, uid, hash)
		if risk >= 75 {
			_, _ = db.Exec(`INSERT INTO incidents (publication_id, title, severity, status) VALUES ($1, $2, 'high', 'open')`, pid, "Высокий риск при API-приёме: "+req.Title)
		}
		logAudit(c, &uid, email, "content", "API_INGEST_CREATED", fmt.Sprintf("Ingested publication %s (risk=%d)", pid, risk))
		c.JSON(http.StatusCreated, gin.H{"id": pid, "status": "pending", "risk_score": risk, "content_hash": hash})
	})

	api.GET("/auth/captcha", func(c *gin.Context) {
		cid, q, opts := createCaptchaChallenge()
		c.JSON(http.StatusOK, gin.H{"captcha_id": cid, "question": q, "options": opts})
	})

	api.POST("/auth/captcha/verify", func(c *gin.Context) {
		var req struct {
			CaptchaID string `json:"captcha_id" binding:"required"`
			Answer    int    `json:"answer"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный запрос проверки"})
			return
		}
		if !verifyCaptchaChallenge(req.CaptchaID, req.Answer) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Неверный ответ проверки, попробуйте ещё раз"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"verified": true, "captcha_token": req.CaptchaID})
	})

	api.POST("/auth/register", func(c *gin.Context) {
		var req struct {
			Username     string `json:"username"`
			Email        string `json:"email"`
			Password     string `json:"password"`
			CaptchaToken string `json:"captcha_token"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный формат запроса"})
			return
		}
		fieldErrs := map[string]string{}
		if msg := validateUsername(req.Username); msg != "" {
			fieldErrs["username"] = msg
		}
		if msg := validateEmail(req.Email); msg != "" {
			fieldErrs["email"] = msg
		}
		if msg := validatePassword(req.Password); msg != "" {
			fieldErrs["password"] = msg
		}
		if len(fieldErrs) > 0 {
			firstMsg := "Проверьте корректность заполнения полей"
			for _, k := range []string{"username", "email", "password"} {
				if m, ok := fieldErrs[k]; ok {
					firstMsg = m
					break
				}
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": firstMsg, "fields": fieldErrs})
			return
		}
		if !consumeVerifiedCaptcha(req.CaptchaToken) {
			logAudit(c, nil, req.Email, "security", "CAPTCHA_FAILED", "Регистрация отклонена: не пройдена проверка CAPTCHA")
			c.JSON(http.StatusBadRequest, gin.H{
				"error":  "Пожалуйста, подтвердите, что вы не робот",
				"fields": gin.H{"captcha": "Пройдите проверку CAPTCHA перед регистрацией"},
			})
			return
		}
		hash, _ := bcrypt.GenerateFromPassword([]byte(req.Password), 10)
		var uid string
		cleanUser := strings.TrimSpace(req.Username)
		cleanEmail := strings.ToLower(strings.TrimSpace(req.Email))
		err := db.QueryRow(
			`INSERT INTO users (username, email, password_hash, role, status, is_active, email_verified, email_2fa_enabled)
			 VALUES ($1, $2, $3, 'editor', 'pending_email', FALSE, FALSE, TRUE) RETURNING id`,
			cleanUser, cleanEmail, string(hash),
		).Scan(&uid)
		if err != nil {
			c.JSON(http.StatusConflict, gin.H{
				"error":  "Пользователь с таким email или логином уже существует",
				"fields": gin.H{"email": "Email или логин уже заняты"},
			})
			return
		}
		smtpSent, smtpErr := issueEmailCode(uid, cleanEmail, "register")
		if !smtpSent {
			_, _ = db.Exec(`DELETE FROM users WHERE id=$1`, uid)
			logAudit(c, nil, cleanEmail, "security", "EMAIL_SEND_FAILED", "Ошибка отправки письма при регистрации: "+smtpErr)
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": smtpErr})
			return
		}
		logAudit(c, &uid, cleanEmail, "auth", "REGISTER", "Регистрация нового пользователя "+cleanUser+" (код подтверждения отправлен на email)")
		c.JSON(http.StatusCreated, gin.H{
			"id":                    uid,
			"username":              cleanUser,
			"email":                 cleanEmail,
			"email_masked":          maskEmail(cleanEmail),
			"requires_email_verify": true,
			"message":               "На ваш email отправлен 6-значный код подтверждения",
		})
	})

	api.POST("/auth/verify-email", func(c *gin.Context) {
		var req struct {
			Email string `json:"email"`
			Code  string `json:"code"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Email) == "" || len(strings.TrimSpace(req.Code)) != 6 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Введите email и 6-значный код подтверждения"})
			return
		}
		email := strings.ToLower(strings.TrimSpace(req.Email))
		var uid, username string
		if err := db.QueryRow(`SELECT id, username FROM users WHERE LOWER(email)=$1`, email).Scan(&uid, &username); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Пользователь не найден"})
			return
		}
		if !verifyEmailCode(uid, req.Code, "register") {
			logAudit(c, &uid, email, "security", "EMAIL_VERIFY_FAILED", "Неверный или истёкший код подтверждения email")
			c.JSON(http.StatusBadRequest, gin.H{"error": "Неверный или просроченный 6-значный код"})
			return
		}
		_, _ = db.Exec(`UPDATE users SET email_verified=TRUE, email_2fa_enabled=TRUE, status='pending_approval' WHERE id=$1`, uid)
		logAudit(c, &uid, email, "auth", "EMAIL_VERIFIED", "Email подтверждён, включена Email 2FA; заявка пользователя "+username+" передана администратору")
		c.JSON(http.StatusOK, gin.H{
			"verified": true,
			"status":   "pending_approval",
			"message":  "Email подтверждён и 2FA по почте активирована! Ваша заявка отправлена администратору на одобрение.",
		})
	})

	api.POST("/auth/resend-code", func(c *gin.Context) {
		var req struct {
			Email   string `json:"email"`
			Purpose string `json:"purpose"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Email) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Укажите email"})
			return
		}
		purpose := req.Purpose
		if purpose != "register" && purpose != "login_2fa" {
			purpose = "login_2fa"
		}
		email := strings.ToLower(strings.TrimSpace(req.Email))
		var uid string
		if err := db.QueryRow(`SELECT id FROM users WHERE LOWER(email)=$1`, email).Scan(&uid); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Пользователь не найден"})
			return
		}
		smtpSent, smtpErr := issueEmailCode(uid, email, purpose)
		if !smtpSent {
			logAudit(c, &uid, email, "security", "EMAIL_SEND_FAILED", "Ошибка повторной отправки кода: "+smtpErr)
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": smtpErr})
			return
		}
		logAudit(c, &uid, email, "auth", "EMAIL_CODE_RESENT", "Повторная отправка 6-значного кода ("+purpose+")")
		c.JSON(http.StatusOK, gin.H{
			"message":      "Новый 6-значный код отправлен на " + maskEmail(email),
			"email_masked": maskEmail(email),
		})
	})

	api.POST("/auth/login", func(c *gin.Context) {
		var req struct {
			Login     string `json:"login"`
			Email     string `json:"email"`
			Password  string `json:"password"`
			EmailCode string `json:"email_code"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный формат запроса"})
			return
		}
		ident := strings.TrimSpace(req.Login)
		if ident == "" {
			ident = strings.TrimSpace(req.Email)
		}
		fieldErrs := map[string]string{}
		if ident == "" {
			fieldErrs["email"] = "Введите email или логин"
		}
		if strings.TrimSpace(req.Password) == "" {
			fieldErrs["password"] = "Введите пароль"
		}
		if len(fieldErrs) > 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Заполните логин/email и пароль", "fields": fieldErrs})
			return
		}

		identLower := strings.ToLower(ident)
		var uid, username, email, hash, role, status string
		var isActive, email2FA bool
		var failed, tokVer int
		var lockedUntil sql.NullTime

		err := db.QueryRow(`
			SELECT id, username, email, password_hash, role, COALESCE(status, 'active'), is_active, COALESCE(email_2fa_enabled, FALSE), failed_attempts, locked_until, token_version
			FROM users
			WHERE LOWER(email)=$1 OR LOWER(username)=$1`,
			identLower,
		).Scan(&uid, &username, &email, &hash, &role, &status, &isActive, &email2FA, &failed, &lockedUntil, &tokVer)
		if err != nil {
			logAudit(c, nil, identLower, "security", "LOGIN_FAILED", "Попытка входа в несуществующий аккаунт")
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Неверный логин/email или пароль"})
			return
		}
		if lockedUntil.Valid && time.Now().Before(lockedUntil.Time) {
			logAudit(c, &uid, email, "security", "LOGIN_BLOCKED", "Попытка входа во время блокировки")
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "Аккаунт временно заблокирован на 5 минут (защита от перебора паролей)"})
			return
		}
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
			failed++
			if failed >= 5 {
				_, _ = db.Exec(`UPDATE users SET failed_attempts=$1, locked_until=$2 WHERE id=$3`, failed, time.Now().Add(5*time.Minute), uid)
			} else {
				_, _ = db.Exec(`UPDATE users SET failed_attempts=$1 WHERE id=$2`, failed, uid)
			}
			logAudit(c, &uid, email, "security", "LOGIN_FAILED", fmt.Sprintf("Неверный пароль (попытка %d/5)", failed))
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Неверный логин/email или пароль"})
			return
		}

		if status == "pending_email" {
			smtpSent, smtpErr := issueEmailCode(uid, email, "register")
			if !smtpSent {
				logAudit(c, &uid, email, "security", "EMAIL_SEND_FAILED", "Ошибка отправки кода подтверждения email: "+smtpErr)
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": smtpErr})
				return
			}
			c.JSON(http.StatusAccepted, gin.H{
				"requires_email_verify": true,
				"email":                 email,
				"email_masked":          maskEmail(email),
				"message":               "Сначала подтвердите ваш email. 6-значный код отправлен на почту.",
			})
			return
		}
		if status == "pending_approval" {
			c.JSON(http.StatusForbidden, gin.H{"error": "Ваш email подтверждён. Ожидайте одобрения учётной записи администратором."})
			return
		}
		if !isActive || status == "blocked" {
			logAudit(c, &uid, email, "security", "LOGIN_BLOCKED", "Попытка входа в заблокированный аккаунт")
			c.JSON(http.StatusForbidden, gin.H{"error": "Учётная запись заблокирована администратором"})
			return
		}

		if email2FA {
			if strings.TrimSpace(req.EmailCode) == "" {
				smtpSent, smtpErr := issueEmailCode(uid, email, "login_2fa")
				if !smtpSent {
					logAudit(c, &uid, email, "security", "EMAIL_SEND_FAILED", "Ошибка отправки кода 2FA: "+smtpErr)
					c.JSON(http.StatusServiceUnavailable, gin.H{"error": smtpErr})
					return
				}
				logAudit(c, &uid, email, "auth", "EMAIL_2FA_SENT", "Отправлен 6-значный код двухфакторной аутентификации на email")
				c.JSON(http.StatusAccepted, gin.H{
					"requires_2fa": true,
					"email":        email,
					"email_masked": maskEmail(email),
					"message":      "На ваш email отправлен 6-значный код подтверждения входа (действителен 10 минут)",
				})
				return
			}
			if !verifyEmailCode(uid, req.EmailCode, "login_2fa") {
				logAudit(c, &uid, email, "security", "EMAIL_2FA_FAILED", "Неверный или истёкший код Email 2FA")
				c.JSON(http.StatusUnauthorized, gin.H{"error": "Неверный или просроченный 6-значный код с email"})
				return
			}
		}

		_, _ = db.Exec(`UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=$1`, uid)
		access, refresh, _ := generateTokens(uid, email, role, tokVer)
		setRefreshCookie(c, refresh)
		if email2FA {
			logAudit(c, &uid, email, "auth", "LOGIN_SUCCESS_2FA", "Успешный вход с двухфакторной аутентификацией (Email 2FA)")
		} else {
			logAudit(c, &uid, email, "auth", "LOGIN_SUCCESS", "Успешный вход в систему")
		}
		c.JSON(http.StatusOK, gin.H{
			"access_token": access,
			"user": gin.H{
				"id":                uid,
				"username":          username,
				"email":             email,
				"role":              role,
				"email_2fa_enabled": email2FA,
			},
		})
	})

	api.POST("/auth/logout", func(c *gin.Context) {
		c.SetCookie("refresh_token", "", -1, "/api/auth", "", true, true)
		c.JSON(http.StatusOK, gin.H{"status": "logged out"})
	})

	prot := api.Group("/")
	prot.Use(authMiddleware())

	prot.GET("/profile", func(c *gin.Context) {
		uid := c.GetString("user_id")
		var username, email, role, status string
		var email2FA bool
		var tokVer int
		var createdAt, pwChangedAt time.Time
		if err := db.QueryRow(
			`SELECT username, email, role, COALESCE(status,'active'), COALESCE(email_2fa_enabled, FALSE), token_version, created_at, password_changed_at FROM users WHERE id=$1`, uid,
		).Scan(&username, &email, &role, &status, &email2FA, &tokVer, &createdAt, &pwChangedAt); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
			return
		}
		daysLeft := 90 - int(time.Since(pwChangedAt).Hours()/24)
		if daysLeft < 0 {
			daysLeft = 0
		}

		sessRows, _ := db.Query(`
			SELECT action, ip_address, COALESCE(user_agent, ''), created_at
			FROM audit_logs
			WHERE user_id=$1 AND action IN ('LOGIN_SUCCESS', 'LOGIN_SUCCESS_2FA', 'PASSWORD_CHANGED', 'SESSIONS_REVOKED', 'EMAIL_2FA_ENABLED', 'EMAIL_2FA_DISABLED')
			ORDER BY created_at DESC LIMIT 8`, uid)
		sessions := []gin.H{}
		if sessRows != nil {
			defer sessRows.Close()
			for sessRows.Next() {
				var act, ip, ua string
				var ts time.Time
				if sessRows.Scan(&act, &ip, &ua, &ts) == nil {
					sessions = append(sessions, gin.H{"action": act, "ip_address": ip, "user_agent": ua, "created_at": ts})
				}
			}
		}

		keyRows, _ := db.Query(`SELECT id, name, key_prefix, revoked, last_used_at, created_at FROM api_keys WHERE user_id=$1 ORDER BY created_at DESC`, uid)
		keys := []gin.H{}
		if keyRows != nil {
			defer keyRows.Close()
			for keyRows.Next() {
				var id, name, prefix string
				var rev bool
				var lastUsed sql.NullTime
				var cr time.Time
				if keyRows.Scan(&id, &name, &prefix, &rev, &lastUsed, &cr) == nil {
					var lu interface{}
					if lastUsed.Valid {
						lu = lastUsed.Time
					}
					keys = append(keys, gin.H{"id": id, "name": name, "key_prefix": prefix, "revoked": rev, "last_used_at": lu, "created_at": cr})
				}
			}
		}

		c.JSON(http.StatusOK, gin.H{
			"id":                 uid,
			"username":           username,
			"email":              email,
			"role":               role,
			"status":             status,
			"email_2fa_enabled":  email2FA,
			"token_version":      tokVer,
			"created_at":         createdAt,
			"password_days_left": daysLeft,
			"recent_sessions":    sessions,
			"api_keys":           keys,
		})
	})

	prot.POST("/profile/2fa/toggle", func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный запрос"})
			return
		}
		_, _ = db.Exec(`UPDATE users SET email_2fa_enabled=$1 WHERE id=$2`, req.Enabled, uid)
		if req.Enabled {
			logAudit(c, &uid, email, "auth", "EMAIL_2FA_ENABLED", "Включена двухфакторная аутентификация по Email")
		} else {
			logAudit(c, &uid, email, "auth", "EMAIL_2FA_DISABLED", "Отключена двухфакторная аутентификация по Email")
		}
		c.JSON(http.StatusOK, gin.H{"email_2fa_enabled": req.Enabled})
	})

	prot.POST("/profile/api-keys", func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		var req struct {
			Name string `json:"name"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || utf8.RuneCountInString(strings.TrimSpace(req.Name)) < 2 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Название ключа должно содержать минимум 2 символа", "fields": gin.H{"name": "Минимум 2 символа"}})
			return
		}
		rawKey, prefix := generateAPIKey()
		var kid string
		err := db.QueryRow(
			`INSERT INTO api_keys (user_id, name, key_prefix, key_hash) VALUES ($1, $2, $3, $4) RETURNING id`,
			uid, strings.TrimSpace(req.Name), prefix, sha256String(rawKey),
		).Scan(&kid)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		logAudit(c, &uid, email, "auth", "API_KEY_CREATED", "Создан API-ключ для внешнего приёма новостей: "+req.Name)
		c.JSON(http.StatusCreated, gin.H{"id": kid, "api_key": rawKey, "prefix": prefix})
	})

	prot.DELETE("/profile/api-keys/:id", func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		kid := c.Param("id")
		_, _ = db.Exec(`UPDATE api_keys SET revoked=TRUE WHERE id=$1 AND user_id=$2`, kid, uid)
		logAudit(c, &uid, email, "auth", "API_KEY_REVOKED", "Отозван API-ключ "+kid)
		c.JSON(http.StatusOK, gin.H{"status": "revoked"})
	})

	prot.POST("/profile/change-password", func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		role := c.GetString("role")
		var req struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный формат запроса"})
			return
		}
		fieldErrs := map[string]string{}
		if strings.TrimSpace(req.CurrentPassword) == "" {
			fieldErrs["current_password"] = "Введите текущий пароль"
		}
		if msg := validatePassword(req.NewPassword); msg != "" {
			fieldErrs["new_password"] = msg
		}
		if len(fieldErrs) > 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Проверьте поля смены пароля", "fields": fieldErrs})
			return
		}
		var hash string
		_ = db.QueryRow(`SELECT password_hash FROM users WHERE id=$1`, uid).Scan(&hash)
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.CurrentPassword)) != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Неверный текущий пароль", "fields": gin.H{"current_password": "Текущий пароль указан неверно"}})
			return
		}
		newHash, _ := bcrypt.GenerateFromPassword([]byte(req.NewPassword), 10)
		var newVer int
		_ = db.QueryRow(
			`UPDATE users SET password_hash=$1, password_changed_at=NOW(), token_version=token_version+1 WHERE id=$2 RETURNING token_version`,
			string(newHash), uid,
		).Scan(&newVer)
		access, refresh, _ := generateTokens(uid, email, role, newVer)
		setRefreshCookie(c, refresh)
		invalidateUserSession(uid)
		logAudit(c, &uid, email, "auth", "PASSWORD_CHANGED", "Пароль обновлён, старые сессии завершены")
		c.JSON(http.StatusOK, gin.H{"status": "ok", "access_token": access})
	})

	prot.POST("/profile/revoke-sessions", func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		role := c.GetString("role")
		var newVer int
		_ = db.QueryRow(`UPDATE users SET token_version=token_version+1 WHERE id=$1 RETURNING token_version`, uid).Scan(&newVer)
		access, refresh, _ := generateTokens(uid, email, role, newVer)
		setRefreshCookie(c, refresh)
		invalidateUserSession(uid)
		logAudit(c, &uid, email, "auth", "SESSIONS_REVOKED", "Принудительно завершены все остальные активные сессии")
		c.JSON(http.StatusOK, gin.H{"status": "revoked", "access_token": access})
	})

	prot.POST("/analyze", func(c *gin.Context) {
		var req struct {
			Title     string `json:"title"`
			Content   string `json:"content"`
			SourceURL string `json:"source_url"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
			return
		}
		domain := ""
		if u, err := url.Parse(strings.TrimSpace(req.SourceURL)); err == nil && u.Host != "" {
			domain = strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
		} else {
			domain = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(req.SourceURL)), "www.")
		}
		trust := 50
		quarantined := false
		sourceName := "Неизвестный источник (отсутствует в реестре)"
		if domain != "" {
			var name string
			var tr int
			var q bool
			if err := db.QueryRow(`SELECT name, trust_score, quarantined FROM media_sources WHERE LOWER(domain)=$1`, domain).Scan(&name, &tr, &q); err == nil {
				trust = tr
				quarantined = q
				sourceName = name
			}
		}
		risk, reasons := evaluateRisk(req.Title, req.Content, trust, quarantined)
		verdict := "Низкий риск (высокая достоверность)"
		if risk >= 67 {
			verdict = "Высокий риск дезинформации / фейка"
		} else if risk >= 34 {
			verdict = "Средний риск — требуется ручная проверка"
		}
		c.JSON(http.StatusOK, gin.H{
			"domain": domain, "source_name": sourceName, "trust_score": trust,
			"quarantined": quarantined, "risk_score": risk, "verdict": verdict,
			"reasons": reasons, "sha256": computeContentHash(req.Title, req.Content, req.SourceURL),
		})
	})

	prot.GET("/stats", func(c *gin.Context) {
		var total, verified, fake, pending, disputed, lowRisk, medRisk, highRisk int
		_ = db.QueryRow(`
			SELECT
				COUNT(*),
				COUNT(*) FILTER (WHERE status='verified'),
				COUNT(*) FILTER (WHERE status='fake'),
				COUNT(*) FILTER (WHERE status='pending'),
				COUNT(*) FILTER (WHERE status='disputed'),
				COUNT(*) FILTER (WHERE risk_score <= 33),
				COUNT(*) FILTER (WHERE risk_score BETWEEN 34 AND 66),
				COUNT(*) FILTER (WHERE risk_score >= 67)
			FROM publications`).Scan(&total, &verified, &fake, &pending, &disputed, &lowRisk, &medRisk, &highRisk)

		var sources, quarantined, openIncidents, pendingRequests int
		_ = db.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE quarantined=TRUE) FROM media_sources`).Scan(&sources, &quarantined)
		_ = db.QueryRow(`SELECT COUNT(*) FROM incidents WHERE status != 'resolved'`).Scan(&openIncidents)

		var roleAdmin, roleVerifier, roleEditor int
		_ = db.QueryRow(`
			SELECT
				COUNT(*) FILTER (WHERE role='admin' AND COALESCE(status,'active')='active'),
				COUNT(*) FILTER (WHERE role='verifier' AND COALESCE(status,'active')='active'),
				COUNT(*) FILTER (WHERE role='editor' AND COALESCE(status,'active')='active'),
				COUNT(*) FILTER (WHERE COALESCE(status,'active')='pending_approval')
			FROM users`).Scan(&roleAdmin, &roleVerifier, &roleEditor, &pendingRequests)

		// Single grouped query for 7-day publications & incidents (instead of 14 queries)
		today := time.Now().Truncate(24 * time.Hour)
		start7 := today.AddDate(0, 0, -6)
		pubByDay := map[string]int{}
		incByDay := map[string]int{}

		if pDayRows, err := db.Query(`SELECT TO_CHAR(DATE_TRUNC('day', created_at), 'DD.MM'), COUNT(*) FROM publications WHERE created_at >= $1 GROUP BY 1`, start7); err == nil {
			for pDayRows.Next() {
				var d string
				var cnt int
				if pDayRows.Scan(&d, &cnt) == nil {
					pubByDay[d] = cnt
				}
			}
			pDayRows.Close()
		}
		if iDayRows, err := db.Query(`SELECT TO_CHAR(DATE_TRUNC('day', created_at), 'DD.MM'), COUNT(*) FROM incidents WHERE created_at >= $1 GROUP BY 1`, start7); err == nil {
			for iDayRows.Next() {
				var d string
				var cnt int
				if iDayRows.Scan(&d, &cnt) == nil {
					incByDay[d] = cnt
				}
			}
			iDayRows.Close()
		}
		activityByDay := make([]gin.H, 0, 7)
		for i := 6; i >= 0; i-- {
			dKey := today.AddDate(0, 0, -i).Format("02.01")
			activityByDay = append(activityByDay, gin.H{
				"date":         dKey,
				"publications": pubByDay[dKey],
				"incidents":    incByDay[dKey],
			})
		}

		integrityBroken := 0
		if rows, err := db.Query(`SELECT title, content, source_url, content_hash FROM publications`); err == nil {
			for rows.Next() {
				var t, ct, u, h string
				if rows.Scan(&t, &ct, &u, &h) == nil && computeContentHash(t, ct, u) != h {
					integrityBroken++
				}
			}
			rows.Close()
		}

		bySource := []gin.H{}
		if srcRows, err := db.Query(`
			SELECT s.name, s.trust_score, s.quarantined,
				COUNT(p.id) AS total,
				COUNT(p.id) FILTER (WHERE p.status='fake') AS fake_cnt,
				COUNT(p.id) FILTER (WHERE p.status='verified') AS ver_cnt
			FROM media_sources s
			LEFT JOIN publications p ON p.source_id = s.id
			GROUP BY s.id
			ORDER BY total DESC, s.trust_score DESC`); err == nil {
			for srcRows.Next() {
				var name string
				var trust, tot, fk, vr int
				var q bool
				if srcRows.Scan(&name, &trust, &q, &tot, &fk, &vr) == nil {
					bySource = append(bySource, gin.H{"name": name, "trust_score": trust, "quarantined": q, "total": tot, "fake": fk, "verified": vr})
				}
			}
			srcRows.Close()
		}

		c.JSON(http.StatusOK, gin.H{
			"total_publications": total, "verified": verified, "fake": fake,
			"pending": pending, "disputed": disputed, "total_sources": sources,
			"quarantined": quarantined, "integrity_broken": integrityBroken,
			"open_incidents": openIncidents, "pending_requests": pendingRequests,
			"risk_buckets":    gin.H{"low": lowRisk, "medium": medRisk, "high": highRisk},
			"users_by_role":   gin.H{"admin": roleAdmin, "verifier": roleVerifier, "editor": roleEditor},
			"activity_by_day": activityByDay,
			"by_source":       bySource,
		})
	})

	prot.GET("/publications", func(c *gin.Context) {
		rows, err := db.Query(`
			SELECT p.id, p.title, p.content, p.source_url, COALESCE(p.source_id::text, ''), COALESCE(s.name, 'Неизвестный'), p.status, p.risk_score, p.content_hash, p.created_at, COALESCE(au.username, ''), COALESCE(vu.username, '')
			FROM publications p
			LEFT JOIN media_sources s ON s.id = p.source_id
			LEFT JOIN users au ON au.id = p.author_id
			LEFT JOIN users vu ON vu.id = p.verified_by
			ORDER BY p.created_at DESC`)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer rows.Close()
		list := []gin.H{}
		for rows.Next() {
			var id, title, content, srcURL, srcID, srcName, status, hash, authorName, verifierName string
			var risk int
			var created time.Time
			_ = rows.Scan(&id, &title, &content, &srcURL, &srcID, &srcName, &status, &risk, &hash, &created, &authorName, &verifierName)
			valid := computeContentHash(title, content, srcURL) == hash
			list = append(list, gin.H{
				"id": id, "title": title, "content": content, "source_url": srcURL,
				"source_id": srcID, "source_name": srcName, "status": status,
				"risk_score": risk, "content_hash": hash, "integrity_valid": valid,
				"author_name": authorName, "verified_by_name": verifierName, "created_at": created,
			})
		}
		c.JSON(http.StatusOK, list)
	})

	prot.GET("/publications/:id/versions", func(c *gin.Context) {
		pid := c.Param("id")
		rows, err := db.Query(`
			SELECT v.id, COALESCE(u.email, 'system'), v.action, v.prev_hash, v.version_hash, v.created_at
			FROM publication_versions v
			LEFT JOIN users u ON u.id = v.changed_by
			WHERE v.publication_id=$1
			ORDER BY v.created_at ASC`, pid)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer rows.Close()
		list := []gin.H{}
		for rows.Next() {
			var id, actor, act, prevH, verH string
			var ts time.Time
			_ = rows.Scan(&id, &actor, &act, &prevH, &verH, &ts)
			list = append(list, gin.H{"id": id, "actor": actor, "action": act, "prev_hash": prevH, "version_hash": verH, "created_at": ts})
		}
		c.JSON(http.StatusOK, list)
	})

	prot.POST("/publications/sync-rss", requireRole("admin", "verifier"), func(c *gin.Context) {
		email := c.GetString("email")
		added, checked, errs := syncRSSFeeds(email)
		c.JSON(http.StatusOK, gin.H{"added": added, "feeds_checked": checked, "errors": errs})
	})

	prot.POST("/publications", func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		var req struct {
			Title     string `json:"title"`
			Content   string `json:"content"`
			SourceURL string `json:"source_url"`
			SourceID  string `json:"source_id"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный формат запроса"})
			return
		}
		if fieldErrs := validatePublication(req.Title, req.Content, req.SourceURL); len(fieldErrs) > 0 {
			firstMsg := "Проверьте заполнение полей публикации"
			for _, k := range []string{"title", "content", "source_url"} {
				if m, ok := fieldErrs[k]; ok {
					firstMsg = m
					break
				}
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": firstMsg, "fields": fieldErrs})
			return
		}
		title := strings.TrimSpace(req.Title)
		content := strings.TrimSpace(req.Content)
		srcURL := strings.TrimSpace(req.SourceURL)
		trust := 50
		quarantined := false
		var srcID *string
		if req.SourceID != "" {
			srcID = &req.SourceID
			_ = db.QueryRow(`SELECT trust_score, quarantined FROM media_sources WHERE id=$1`, req.SourceID).Scan(&trust, &quarantined)
		}
		risk, _ := evaluateRisk(title, content, trust, quarantined)
		hash := computeContentHash(title, content, srcURL)
		var pid string
		err := db.QueryRow(
			`INSERT INTO publications (title, content, source_url, source_id, author_id, risk_score, content_hash) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			title, content, srcURL, srcID, uid, risk, hash,
		).Scan(&pid)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось сохранить публикацию"})
			return
		}
		_, _ = db.Exec(`INSERT INTO publication_versions (publication_id, changed_by, action, prev_hash, version_hash) VALUES ($1,$2,'CREATED','',$3)`, pid, uid, hash)
		if risk >= 75 {
			_, _ = db.Exec(`INSERT INTO incidents (publication_id, title, severity, status) VALUES ($1, $2, 'high', 'open')`, pid, "Подозрительная публикация (риск "+fmt.Sprintf("%d%%", risk)+"): "+title)
		}
		logAudit(c, &uid, email, "content", "PUBLICATION_CREATE", fmt.Sprintf("Создана публикация «%s» (риск=%d%%)", title, risk))
		c.JSON(http.StatusCreated, gin.H{"id": pid, "title": title, "status": "pending", "risk_score": risk, "content_hash": hash})
	})

	prot.PUT("/publications/:id", func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		pid := c.Param("id")
		var req struct {
			Title     string `json:"title"`
			Content   string `json:"content"`
			SourceURL string `json:"source_url"`
			SourceID  string `json:"source_id"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный формат запроса"})
			return
		}
		if fieldErrs := validatePublication(req.Title, req.Content, req.SourceURL); len(fieldErrs) > 0 {
			firstMsg := "Проверьте заполнение полей публикации"
			for _, k := range []string{"title", "content", "source_url"} {
				if m, ok := fieldErrs[k]; ok {
					firstMsg = m
					break
				}
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": firstMsg, "fields": fieldErrs})
			return
		}
		req.Title = strings.TrimSpace(req.Title)
		req.Content = strings.TrimSpace(req.Content)
		req.SourceURL = strings.TrimSpace(req.SourceURL)
		var oldHash string
		if err := db.QueryRow(`SELECT content_hash FROM publications WHERE id=$1`, pid).Scan(&oldHash); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "publication not found"})
			return
		}
		trust := 50
		quarantined := false
		var srcID *string
		if req.SourceID != "" {
			srcID = &req.SourceID
			_ = db.QueryRow(`SELECT trust_score, quarantined FROM media_sources WHERE id=$1`, req.SourceID).Scan(&trust, &quarantined)
		}
		risk, _ := evaluateRisk(req.Title, req.Content, trust, quarantined)
		newHash := computeContentHash(req.Title, req.Content, req.SourceURL)
		_, err := db.Exec(
			`UPDATE publications SET title=$1, content=$2, source_url=$3, source_id=$4, risk_score=$5, content_hash=$6, status='pending', updated_at=NOW() WHERE id=$7`,
			req.Title, req.Content, req.SourceURL, srcID, risk, newHash, pid,
		)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		_, _ = db.Exec(`INSERT INTO publication_versions (publication_id, changed_by, action, prev_hash, version_hash) VALUES ($1,$2,'EDITED',$3,$4)`, pid, uid, oldHash, newHash)
		logAudit(c, &uid, email, "content", "PUBLICATION_EDIT", fmt.Sprintf("Отредактирована публикация %s (новый SHA-256=%s...)", pid, newHash[:12]))
		c.JSON(http.StatusOK, gin.H{"status": "updated", "content_hash": newHash, "risk_score": risk})
	})

	prot.POST("/publications/:id/alert", func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		pid := c.Param("id")
		var title string
		if err := db.QueryRow(`SELECT title FROM publications WHERE id=$1`, pid).Scan(&title); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Публикация не найдена"})
			return
		}
		var iid string
		err := db.QueryRow(
			`INSERT INTO incidents (publication_id, title, severity, status, assigned_to) VALUES ($1, $2, 'critical', 'open', $3) RETURNING id`,
			pid, "Срочный сигнал тревоги: "+title, uid,
		).Scan(&iid)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось открыть инцидент"})
			return
		}
		logAudit(c, &uid, email, "security", "PANIC_ALERT_TRIGGERED", "Открыт срочный инцидент по публикации «"+title+"»")
		c.JSON(http.StatusCreated, gin.H{"id": iid, "title": title})
	})

	prot.PATCH("/publications/:id/verify", requireRole("admin", "verifier"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		pid := c.Param("id")
		var req struct {
			Status string `json:"status"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || !isValidStatus(req.Status) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Допустимые статусы: pending, verified, fake, disputed"})
			return
		}
		var title, content, srcURL, oldHash string
		var srcID sql.NullString
		if err := db.QueryRow(`SELECT title, content, source_url, content_hash, source_id FROM publications WHERE id=$1`, pid).Scan(&title, &content, &srcURL, &oldHash, &srcID); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		newHash := computeContentHash(title, content, srcURL)
		_, err := db.Exec(`UPDATE publications SET status=$1, verified_by=$2, content_hash=$3, updated_at=NOW() WHERE id=$4`, req.Status, uid, newHash, pid)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		_, _ = db.Exec(`INSERT INTO publication_versions (publication_id, changed_by, action, prev_hash, version_hash) VALUES ($1,$2,$3,$4,$5)`, pid, uid, "STATUS_"+strings.ToUpper(req.Status), oldHash, newHash)
		logAudit(c, &uid, email, "content", "PUBLICATION_VERIFY", fmt.Sprintf("Статус публикации «%s» изменён на %s", title, req.Status))

		autoQuarantined := false
		if req.Status == "fake" {
			var exists int
			_ = db.QueryRow(`SELECT COUNT(*) FROM incidents WHERE publication_id=$1`, pid).Scan(&exists)
			if exists == 0 {
				_, _ = db.Exec(`INSERT INTO incidents (publication_id, title, severity, status, assigned_to) VALUES ($1, $2, 'high', 'open', $3)`, pid, "Подтверждённый фейк: "+title, uid)
			}
			if srcID.Valid {
				var fakeCount int
				_ = db.QueryRow(`SELECT COUNT(*) FROM publications WHERE source_id=$1 AND status='fake'`, srcID.String).Scan(&fakeCount)
				if fakeCount >= 2 {
					var wasQ bool
					var srcName string
					if db.QueryRow(`SELECT quarantined, name FROM media_sources WHERE id=$1`, srcID.String).Scan(&wasQ, &srcName) == nil && !wasQ {
						_, _ = db.Exec(`UPDATE media_sources SET quarantined=TRUE, trust_score=GREATEST(0, trust_score-30) WHERE id=$1`, srcID.String)
						logAudit(c, &uid, email, "security", "AUTO_QUARANTINE", fmt.Sprintf("Источник «%s» автоматически отправлен в карантин (%d фейков)", srcName, fakeCount))
						autoQuarantined = true
					}
				}
			}
		}
		c.JSON(http.StatusOK, gin.H{"id": pid, "title": title, "status": req.Status, "content_hash": newHash, "auto_quarantined": autoQuarantined})
	})

	prot.DELETE("/publications/:id", requireRole("admin"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		pid := c.Param("id")
		var title string
		if err := db.QueryRow(`SELECT title FROM publications WHERE id=$1`, pid).Scan(&title); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Публикация не найдена"})
			return
		}
		if _, err := db.Exec(`DELETE FROM publications WHERE id=$1`, pid); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось удалить публикацию"})
			return
		}
		logAudit(c, &uid, email, "content", "PUBLICATION_DELETE", fmt.Sprintf("Удалена публикация «%s» (%s)", title, pid))
		c.JSON(http.StatusOK, gin.H{"status": "deleted", "title": title})
	})

	prot.GET("/sources", func(c *gin.Context) {
		rows, err := db.Query(`SELECT id, name, domain, trust_score, category, quarantined, COALESCE(rss_url, '') FROM media_sources ORDER BY trust_score DESC`)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer rows.Close()
		list := []gin.H{}
		for rows.Next() {
			var id, name, domain, cat, rss string
			var trust int
			var q bool
			_ = rows.Scan(&id, &name, &domain, &trust, &cat, &q, &rss)
			list = append(list, gin.H{"id": id, "name": name, "domain": domain, "trust_score": trust, "category": cat, "quarantined": q, "rss_url": rss})
		}
		c.JSON(http.StatusOK, list)
	})

	prot.POST("/sources", requireRole("admin", "verifier"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		var req struct {
			Name       string `json:"name"`
			Domain     string `json:"domain"`
			TrustScore int    `json:"trust_score"`
			Category   string `json:"category"`
			RssURL     string `json:"rss_url"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный формат запроса"})
			return
		}
		fieldErrs := validateSource(req.Name, req.Domain, req.TrustScore)
		rssTrim := strings.TrimSpace(req.RssURL)
		if rssTrim != "" {
			if parsed, err := url.ParseRequestURI(rssTrim); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
				fieldErrs["rss_url"] = "URL RSS-ленты должен начинаться с http:// или https://"
			}
		}
		if len(fieldErrs) > 0 {
			firstMsg := "Проверьте поля источника СМИ"
			for _, k := range []string{"name", "domain", "trust_score", "rss_url"} {
				if m, ok := fieldErrs[k]; ok {
					firstMsg = m
					break
				}
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": firstMsg, "fields": fieldErrs})
			return
		}
		if strings.TrimSpace(req.Category) == "" {
			req.Category = "Новостной портал"
		}
		name := strings.TrimSpace(req.Name)
		domain := normalizeDomain(req.Domain)
		quarantined := req.TrustScore < 25

		var sid string
		err := db.QueryRow(
			`INSERT INTO media_sources (name, domain, trust_score, category, quarantined, rss_url) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
			name, domain, req.TrustScore, strings.TrimSpace(req.Category), quarantined, rssTrim,
		).Scan(&sid)
		if err != nil {
			c.JSON(http.StatusConflict, gin.H{
				"error":  "Источник с таким доменом уже существует",
				"fields": gin.H{"domain": "Домен " + domain + " уже зарегистрирован в реестре"},
			})
			return
		}
		logAudit(c, &uid, email, "content", "SOURCE_CREATE", fmt.Sprintf("Добавлен источник «%s» (%s, доверие=%d)", name, domain, req.TrustScore))
		c.JSON(http.StatusCreated, gin.H{"id": sid, "name": name, "domain": domain, "quarantined": quarantined})
	})

	prot.PATCH("/sources/:id", requireRole("admin", "verifier"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		sid := c.Param("id")
		var req struct {
			TrustScore  *int  `json:"trust_score"`
			Quarantined *bool `json:"quarantined"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный формат запроса"})
			return
		}
		var name string
		if err := db.QueryRow(`SELECT name FROM media_sources WHERE id=$1`, sid).Scan(&name); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Источник СМИ не найден"})
			return
		}
		if req.TrustScore != nil {
			if *req.TrustScore < 0 || *req.TrustScore > 100 {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Рейтинг доверия должен быть от 0 до 100"})
				return
			}
			_, _ = db.Exec(`UPDATE media_sources SET trust_score=$1 WHERE id=$2`, *req.TrustScore, sid)
			logAudit(c, &uid, email, "content", "SOURCE_TRUST_UPDATE", fmt.Sprintf("Изменён рейтинг доверия «%s» -> %d", name, *req.TrustScore))
		}
		if req.Quarantined != nil {
			_, _ = db.Exec(`UPDATE media_sources SET quarantined=$1 WHERE id=$2`, *req.Quarantined, sid)
			logAudit(c, &uid, email, "security", "SOURCE_QUARANTINE", fmt.Sprintf("Статус карантина «%s» -> %v", name, *req.Quarantined))
		}
		c.JSON(http.StatusOK, gin.H{"status": "updated", "name": name})
	})

	prot.DELETE("/sources/:id", requireRole("admin"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		sid := c.Param("id")
		var name string
		if err := db.QueryRow(`SELECT name FROM media_sources WHERE id=$1`, sid).Scan(&name); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Источник СМИ не найден"})
			return
		}
		if _, err := db.Exec(`DELETE FROM media_sources WHERE id=$1`, sid); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось удалить источник"})
			return
		}
		logAudit(c, &uid, email, "content", "SOURCE_DELETE", fmt.Sprintf("Удалён источник «%s» (%s)", name, sid))
		c.JSON(http.StatusOK, gin.H{"status": "deleted", "name": name})
	})

	prot.GET("/rules", func(c *gin.Context) {
		rows, err := db.Query(`SELECT id, keyword, weight, COALESCE(description, ''), enabled FROM detection_rules ORDER BY weight DESC, keyword ASC`)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer rows.Close()
		list := []gin.H{}
		for rows.Next() {
			var id, kw, desc string
			var w int
			var en bool
			_ = rows.Scan(&id, &kw, &w, &desc, &en)
			list = append(list, gin.H{"id": id, "keyword": kw, "weight": w, "description": desc, "enabled": en})
		}
		c.JSON(http.StatusOK, list)
	})

	prot.POST("/rules", requireRole("admin", "verifier"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		var req struct {
			Keyword     string `json:"keyword"`
			Weight      int    `json:"weight"`
			Description string `json:"description"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный формат запроса"})
			return
		}
		kw := strings.ToLower(strings.TrimSpace(req.Keyword))
		fieldErrs := map[string]string{}
		if utf8.RuneCountInString(kw) < 2 {
			fieldErrs["keyword"] = "Ключевое слово должно содержать минимум 2 символа"
		}
		if req.Weight < 1 || req.Weight > 50 {
			fieldErrs["weight"] = "Штраф должен быть от 1 до 50"
		}
		if len(fieldErrs) > 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Проверьте поля правила детекции", "fields": fieldErrs})
			return
		}
		var rid string
		err := db.QueryRow(
			`INSERT INTO detection_rules (keyword, weight, description) VALUES ($1,$2,$3) RETURNING id`,
			kw, req.Weight, strings.TrimSpace(req.Description),
		).Scan(&rid)
		if err != nil {
			c.JSON(http.StatusConflict, gin.H{"error": "Такое правило уже существует", "fields": gin.H{"keyword": "Маркер «" + kw + "» уже добавлен"}})
			return
		}
		logAudit(c, &uid, email, "security", "RULE_CREATE", fmt.Sprintf("Добавлено правило детекции «%s» (+%d)", kw, req.Weight))
		c.JSON(http.StatusCreated, gin.H{"id": rid, "keyword": kw, "weight": req.Weight})
	})

	prot.PATCH("/rules/:id/toggle", requireRole("admin", "verifier"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		rid := c.Param("id")
		var en bool
		_ = db.QueryRow(`UPDATE detection_rules SET enabled = NOT enabled WHERE id=$1 RETURNING enabled`, rid).Scan(&en)
		logAudit(c, &uid, email, "security", "RULE_TOGGLE", fmt.Sprintf("Правило %s enabled=%v", rid, en))
		c.JSON(http.StatusOK, gin.H{"enabled": en})
	})

	prot.DELETE("/rules/:id", requireRole("admin"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		rid := c.Param("id")
		_, _ = db.Exec(`DELETE FROM detection_rules WHERE id=$1`, rid)
		logAudit(c, &uid, email, "security", "RULE_DELETE", "Удалено правило детекции "+rid)
		c.JSON(http.StatusOK, gin.H{"status": "deleted"})
	})

	prot.GET("/incidents", func(c *gin.Context) {
		rows, err := db.Query(`
			SELECT i.id, COALESCE(i.publication_id::text, ''), COALESCE(p.title, 'Связанная публикация удалена'),
			       i.title, i.severity, i.status, COALESCE(u.email, 'Не назначен'), COALESCE(i.resolution, ''), i.created_at
			FROM incidents i
			LEFT JOIN publications p ON p.id = i.publication_id
			LEFT JOIN users u ON u.id = i.assigned_to
			ORDER BY CASE i.status WHEN 'open' THEN 1 WHEN 'investigating' THEN 2 ELSE 3 END, i.created_at DESC`)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer rows.Close()

		commentsByInc := map[string][]gin.H{}
		if cRows, cErr := db.Query(`SELECT id, incident_id, author_email, body, created_at FROM incident_comments ORDER BY created_at ASC`); cErr == nil {
			for cRows.Next() {
				var cid, iid, aem, body string
				var cts time.Time
				if cRows.Scan(&cid, &iid, &aem, &body, &cts) == nil {
					commentsByInc[iid] = append(commentsByInc[iid], gin.H{"id": cid, "author_email": aem, "body": body, "created_at": cts})
				}
			}
			cRows.Close()
		}

		list := []gin.H{}
		for rows.Next() {
			var id, pid, pTitle, title, sev, st, assignee, res string
			var created time.Time
			_ = rows.Scan(&id, &pid, &pTitle, &title, &sev, &st, &assignee, &res, &created)
			comments := commentsByInc[id]
			if comments == nil {
				comments = []gin.H{}
			}
			list = append(list, gin.H{
				"id": id, "publication_id": pid, "publication_title": pTitle,
				"title": title, "severity": sev, "status": st,
				"assignee": assignee, "resolution": res, "created_at": created, "comments": comments,
			})
		}
		c.JSON(http.StatusOK, list)
	})

	prot.POST("/incidents", requireRole("admin", "verifier"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		var req struct {
			PublicationID string `json:"publication_id"`
			Title         string `json:"title"`
			Severity      string `json:"severity"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || utf8.RuneCountInString(strings.TrimSpace(req.Title)) < 5 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Описание инцидента должно содержать минимум 5 символов", "fields": gin.H{"title": "Минимум 5 символов"}})
			return
		}
		if req.Severity == "" {
			req.Severity = "high"
		}
		var pid *string
		if req.PublicationID != "" {
			pid = &req.PublicationID
		}
		var iid string
		err := db.QueryRow(
			`INSERT INTO incidents (publication_id, title, severity, status, assigned_to) VALUES ($1,$2,$3,'open',$4) RETURNING id`,
			pid, strings.TrimSpace(req.Title), req.Severity, uid,
		).Scan(&iid)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		logAudit(c, &uid, email, "security", "INCIDENT_CREATE", "Создан инцидент: "+req.Title)
		c.JSON(http.StatusCreated, gin.H{"id": iid})
	})

	prot.PATCH("/incidents/:id", requireRole("admin", "verifier"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		iid := c.Param("id")
		var req struct {
			Status     string `json:"status" binding:"required"`
			Resolution string `json:"resolution"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
			return
		}
		_, _ = db.Exec(`UPDATE incidents SET status=$1, resolution=$2, assigned_to=$3, updated_at=NOW() WHERE id=$4`, req.Status, req.Resolution, uid, iid)
		logAudit(c, &uid, email, "security", "INCIDENT_UPDATE", fmt.Sprintf("Инцидент %s -> %s", iid, req.Status))
		c.JSON(http.StatusOK, gin.H{"status": "updated"})
	})

	prot.POST("/incidents/:id/comments", func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		iid := c.Param("id")
		var req struct {
			Body string `json:"body" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Текст комментария обязателен"})
			return
		}
		_, _ = db.Exec(`INSERT INTO incident_comments (incident_id, author_email, body) VALUES ($1,$2,$3)`, iid, email, strings.TrimSpace(req.Body))
		logAudit(c, &uid, email, "security", "INCIDENT_COMMENT", "Добавлен комментарий к инциденту "+iid)
		c.JSON(http.StatusCreated, gin.H{"status": "added"})
	})

	prot.GET("/admin/requests", requireRole("admin"), func(c *gin.Context) {
		rows, err := db.Query(`
			SELECT id, username, email, role, COALESCE(status,'pending_approval'), COALESCE(email_verified, FALSE), created_at
			FROM users
			WHERE status IN ('pending_approval', 'pending_email')
			ORDER BY created_at DESC`)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer rows.Close()
		list := []gin.H{}
		for rows.Next() {
			var id, u, e, r, st string
			var ev bool
			var cr time.Time
			_ = rows.Scan(&id, &u, &e, &r, &st, &ev, &cr)
			list = append(list, gin.H{
				"id": id, "username": u, "email": e, "role": r,
				"status": st, "email_verified": ev, "created_at": cr,
			})
		}
		c.JSON(http.StatusOK, list)
	})

	prot.POST("/admin/requests/:id/approve", requireRole("admin"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		target := c.Param("id")
		var req struct {
			Role string `json:"role"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || !isValidRole(req.Role) {
			req.Role = "editor"
		}
		var targetName, targetEmail string
		if err := db.QueryRow(`SELECT username, email FROM users WHERE id=$1`, target).Scan(&targetName, &targetEmail); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Заявка не найдена"})
			return
		}
		_, _ = db.Exec(`UPDATE users SET role=$1, status='active', is_active=TRUE, email_verified=TRUE WHERE id=$2`, req.Role, target)
		logAudit(c, &uid, email, "auth", "USER_APPROVED", fmt.Sprintf("Одобрена заявка %s (%s) с ролью %s", targetName, targetEmail, req.Role))
		c.JSON(http.StatusOK, gin.H{"status": "approved", "username": targetName, "role": req.Role})
	})

	prot.GET("/admin/users", requireRole("admin"), func(c *gin.Context) {
		rows, err := db.Query(`
			SELECT id, username, email, role, COALESCE(status,'active'), is_active, COALESCE(email_2fa_enabled, FALSE), created_at
			FROM users
			ORDER BY created_at`)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer rows.Close()
		list := []gin.H{}
		for rows.Next() {
			var id, u, e, r, st string
			var a, e2fa bool
			var cr time.Time
			_ = rows.Scan(&id, &u, &e, &r, &st, &a, &e2fa, &cr)
			list = append(list, gin.H{
				"id": id, "username": u, "email": e, "role": r,
				"status": st, "is_active": a, "email_2fa_enabled": e2fa, "created_at": cr,
			})
		}
		c.JSON(http.StatusOK, list)
	})

	prot.PATCH("/admin/users/:id/role", requireRole("admin"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		target := c.Param("id")
		var req struct {
			Role string `json:"role"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || !isValidRole(req.Role) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Допустимые роли: editor, verifier, admin"})
			return
		}
		if target == uid && req.Role != "admin" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Нельзя понизить собственную роль администратора"})
			return
		}
		var targetName string
		if err := db.QueryRow(`SELECT username FROM users WHERE id=$1`, target).Scan(&targetName); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Пользователь не найден"})
			return
		}
		_, err := db.Exec(`UPDATE users SET role=$1 WHERE id=$2`, req.Role, target)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		logAudit(c, &uid, email, "auth", "ROLE_CHANGE", fmt.Sprintf("Роль пользователя %s изменена на %s", targetName, req.Role))
		c.JSON(http.StatusOK, gin.H{"status": "updated", "username": targetName, "role": req.Role})
	})

	prot.PATCH("/admin/users/:id/status", requireRole("admin"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		target := c.Param("id")
		if target == uid {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Нельзя заблокировать собственную учётную запись"})
			return
		}
		var req struct {
			IsActive bool `json:"is_active"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Некорректный запрос"})
			return
		}
		var targetName string
		if err := db.QueryRow(`SELECT username FROM users WHERE id=$1`, target).Scan(&targetName); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Пользователь не найден"})
			return
		}
		newStatus := "blocked"
		if req.IsActive {
			newStatus = "active"
		}
		_, _ = db.Exec(`UPDATE users SET is_active=$1, status=$2, token_version=token_version+1 WHERE id=$3`, req.IsActive, newStatus, target)
		invalidateUserSession(target)
		logAudit(c, &uid, email, "security", "USER_STATUS_CHANGE", fmt.Sprintf("Статус пользователя %s изменён на %s", targetName, newStatus))
		c.JSON(http.StatusOK, gin.H{"status": newStatus, "username": targetName})
	})

	prot.DELETE("/admin/users/:id", requireRole("admin"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		target := c.Param("id")
		if target == uid {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Нельзя удалить собственную учётную запись"})
			return
		}
		var targetName string
		if err := db.QueryRow(`SELECT username FROM users WHERE id=$1`, target).Scan(&targetName); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Пользователь не найден"})
			return
		}
		_, _ = db.Exec(`DELETE FROM users WHERE id=$1`, target)
		invalidateUserSession(target)
		logAudit(c, &uid, email, "auth", "USER_DELETED", "Удалена учётная запись / отклонена заявка: "+targetName)
		c.JSON(http.StatusOK, gin.H{"status": "deleted", "username": targetName})
	})

	prot.GET("/admin/audit", requireRole("admin"), func(c *gin.Context) {
		rows, err := db.Query(`
			SELECT id, COALESCE(user_email, ''), COALESCE(category, 'system'), COALESCE(action, ''),
			       COALESCE(details, ''), COALESCE(ip_address, ''), COALESCE(user_agent, ''), created_at
			FROM audit_logs
			ORDER BY created_at DESC
			LIMIT 150`)
		if err != nil {
			log.Printf("[AUDIT QUERY ERROR] %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Ошибка чтения журнала аудита: " + err.Error()})
			return
		}
		defer rows.Close()
		list := []gin.H{}
		for rows.Next() {
			var id int64
			var em, cat, act, det, ip, ua string
			var ts time.Time
			if err := rows.Scan(&id, &em, &cat, &act, &det, &ip, &ua, &ts); err == nil {
				list = append(list, gin.H{
					"id": id, "user_email": em, "category": cat, "action": act,
					"details": det, "ip_address": ip, "user_agent": ua, "created_at": ts,
				})
			}
		}
		c.JSON(http.StatusOK, list)
	})

	prot.GET("/admin/audit/export/pdf", requireRole("admin"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		rows, err := db.Query(`
			SELECT created_at, COALESCE(user_email, ''), COALESCE(category, 'system'),
			       COALESCE(action, ''), COALESCE(details, ''), COALESCE(ip_address, '')
			FROM audit_logs
			ORDER BY created_at DESC
			LIMIT 200`)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer rows.Close()
		items := []AuditRow{}
		for rows.Next() {
			var r AuditRow
			if rows.Scan(&r.CreatedAt, &r.UserEmail, &r.Category, &r.Action, &r.Details, &r.IPAddress) == nil {
				items = append(items, r)
			}
		}
		pdfBytes, err := buildAuditPDF(items)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось сформировать PDF: " + err.Error()})
			return
		}
		sig := sha256.Sum256(pdfBytes)
		sigHex := hex.EncodeToString(sig[:])
		logAudit(c, &uid, email, "security", "AUDIT_PDF_EXPORT", "Выгружен PDF-отчёт журнала аудита, SHA-256="+sigHex[:16]+"...")
		c.Header("X-Report-SHA256", sigHex)
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=audit_logs_%s.pdf", time.Now().Format("20060102_1504")))
		c.Data(http.StatusOK, "application/pdf", pdfBytes)
	})

	prot.GET("/admin/alerts", requireRole("admin"), func(c *gin.Context) {
		alerts := []gin.H{}
		pRows, _ := db.Query(`SELECT id, title, content, source_url, content_hash FROM publications`)
		if pRows != nil {
			defer pRows.Close()
			for pRows.Next() {
				var id, t, ct, u, h string
				if pRows.Scan(&id, &t, &ct, &u, &h) == nil && computeContentHash(t, ct, u) != h {
					alerts = append(alerts, gin.H{
						"severity": "critical",
						"type":     "Нарушение целостности SHA-256",
						"message":  fmt.Sprintf("Обнаружено несовпадение контрольной суммы для публикации «%s»", t),
					})
				}
			}
		}

		ipRows, _ := db.Query(`
			SELECT ip_address, COUNT(*)
			FROM audit_logs
			WHERE action IN ('LOGIN_FAILED', 'LOGIN_BLOCKED') AND created_at > NOW() - INTERVAL '24 hours'
			GROUP BY ip_address
			HAVING COUNT(*) >= 3`)
		if ipRows != nil {
			defer ipRows.Close()
			for ipRows.Next() {
				var ip string
				var cnt int
				if ipRows.Scan(&ip, &cnt) == nil {
					alerts = append(alerts, gin.H{
						"severity": "high",
						"type":     "Подозрение на перебор паролей",
						"message":  fmt.Sprintf("С IP %s зафиксировано %d неудачных попыток входа за 24 ч.", ip, cnt),
					})
				}
			}
		}
		c.JSON(http.StatusOK, alerts)
	})

	prot.GET("/reports/export", requireRole("admin", "verifier"), func(c *gin.Context) {
		uid := c.GetString("user_id")
		email := c.GetString("email")
		rows, err := db.Query(`SELECT id, title, status, risk_score, content_hash, created_at FROM publications ORDER BY created_at DESC`)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer rows.Close()
		var sb strings.Builder
		w := csv.NewWriter(&sb)
		_ = w.Write([]string{"ID", "Title", "Status", "RiskScore", "SHA256", "CreatedAt"})
		for rows.Next() {
			var id, t, st, h string
			var risk int
			var ts time.Time
			_ = rows.Scan(&id, &t, &st, &risk, &h, &ts)
			_ = w.Write([]string{id, t, st, fmt.Sprintf("%d", risk), h, ts.Format(time.RFC3339)})
		}
		w.Flush()
		csvBody := sb.String()
		sig := sha256.Sum256([]byte(csvBody))
		sigHex := hex.EncodeToString(sig[:])
		logAudit(c, &uid, email, "content", "REPORT_EXPORT", "Выгружен CSV-отчёт, SHA-256="+sigHex[:16]+"...")
		c.Header("X-Report-SHA256", sigHex)
		c.Header("Content-Disposition", "attachment; filename=media_security_report.csv")
		c.Data(http.StatusOK, "text/csv; charset=utf-8", []byte(csvBody))
	})

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Printf("Server listening on :%s", port)
	_ = r.Run(":" + port)
}
