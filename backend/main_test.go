package main

import (
	"bytes"
	"testing"
	"time"
)

func TestComputeContentHash(t *testing.T) {
	h1 := computeContentHash("Title", "Body", "https://example.com")
	h2 := computeContentHash("Title", "Body", "https://example.com")
	h3 := computeContentHash("Title!", "Body", "https://example.com")
	if h1 != h2 {
		t.Fatalf("expected identical hashes")
	}
	if h1 == h3 {
		t.Fatalf("expected different hashes on tampered content")
	}
}

func TestValidatePassword(t *testing.T) {
	if validatePassword("qwerty") == "" {
		t.Fatalf("expected weak password rejection")
	}
	if validatePassword("Password123") == "" {
		t.Fatalf("expected dictionary word rejection")
	}
	if msg := validatePassword("MediaSec2026"); msg != "" {
		t.Fatalf("expected strong password to pass, got: %s", msg)
	}
}

func TestValidateInputs(t *testing.T) {
	if validateUsername("ab") == "" {
		t.Fatalf("expected short username rejection")
	}
	if validateUsername("editor_ivanov") != "" {
		t.Fatalf("expected valid username to pass")
	}
	if validateEmail("bad-email") == "" {
		t.Fatalf("expected invalid email rejection")
	}
	if validateEmail("user@mediasecurity.ru") != "" {
		t.Fatalf("expected valid email to pass")
	}
	if errs := validatePublication("Hi", "short", "ftp://bad"); len(errs) != 3 {
		t.Fatalf("expected 3 publication validation errors, got %d", len(errs))
	}
	if errs := validatePublication("Официальный релиз", "Подробный текст публикации для проверки системы", "https://tass.ru/news/1"); len(errs) != 0 {
		t.Fatalf("expected valid publication to pass, got %v", errs)
	}
	if errs := validateSource("A", "not_a_domain", 150); len(errs) != 3 {
		t.Fatalf("expected 3 source validation errors, got %d", len(errs))
	}
	if errs := validateSource("ТАСС", "https://www.tass.ru/news", 95); len(errs) != 0 {
		t.Fatalf("expected valid source to pass, got %v", errs)
	}
}

func TestEvaluateRisk(t *testing.T) {
	low, _ := evaluateRisk("Официальный отчёт", "Данные подтверждены", 95, false)
	high, _ := evaluateRisk("Срочно! Шок! Сенсация!!", "Анонимные источники", 15, true)
	if high <= low {
		t.Fatalf("expected high risk (%d) > low risk (%d)", high, low)
	}
}

func TestEmail2FACodeAndMask(t *testing.T) {
	code := generateDigitsCode(6)
	if len(code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", code)
	}
	masked := maskEmail("admin@mediasecurity.ru")
	if masked != "ad***@mediasecurity.ru" {
		t.Fatalf("unexpected masked email: %s", masked)
	}
}

func TestCaptchaFlow(t *testing.T) {
	cid, _, _ := createCaptchaChallenge()
	captchaMu.Lock()
	ans := captchaStore[cid].Answer
	captchaMu.Unlock()

	if !verifyCaptchaChallenge(cid, ans) {
		t.Fatalf("expected valid captcha answer to pass")
	}
	if !consumeVerifiedCaptcha(cid) {
		t.Fatalf("expected verified captcha token to be consumed")
	}
	if consumeVerifiedCaptcha(cid) {
		t.Fatalf("expected replay of captcha token to fail")
	}
}

func TestBuildAuditPDF(t *testing.T) {
	pdfBytes, err := buildAuditPDF([]AuditRow{
		{
			CreatedAt: time.Now(),
			UserEmail: "admin@mediasecurity.ru",
			Category:  "auth",
			Action:    "LOGIN_SUCCESS_2FA",
			Details:   "Успешный вход с Email 2FA",
			IPAddress: "127.0.0.1",
		},
	})
	if err != nil {
		t.Fatalf("expected PDF build to succeed, got: %v", err)
	}
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
		t.Fatalf("expected valid PDF header")
	}
}
