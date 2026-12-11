package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

const openAPISpecJSON = `{
  "openapi": "3.0.3",
  "info": {
    "title": "MediaGuard API",
    "version": "2.0.0",
    "description": "REST API ситуационного центра безопасности СМИ и медиаресурсов (Go + Gin + PostgreSQL). Поддерживает JWT, двухфакторную аутентификацию по Email (SMTP 6-значный код), Anti-Bot CAPTCHA, одобрение заявок администратором, RSS-синхронизацию, контроль целостности SHA-256 и экспорт аудита в PDF."
  },
  "servers": [
    {
      "url": "/",
      "description": "Текущий сервер"
    }
  ],
  "tags": [
    {
      "name": "system",
      "description": "Проверка состояния сервиса"
    },
    {
      "name": "public",
      "description": "Публичная статистика и витрина проверенных публикаций"
    },
    {
      "name": "auth",
      "description": "Регистрация, подтверждение Email, вход с Email 2FA и CAPTCHA"
    },
    {
      "name": "profile",
      "description": "Профиль, управление Email 2FA, сессии и API-ключи"
    },
    {
      "name": "publications",
      "description": "Реестр публикаций, верификация, тревожная кнопка и SHA-256"
    },
    {
      "name": "sources",
      "description": "Реестр источников СМИ, рейтинг доверия и карантин"
    },
    {
      "name": "incidents",
      "description": "Расследование инцидентов и комментарии"
    },
    {
      "name": "rules",
      "description": "Правила детекции дезинформации и экспресс-анализ"
    },
    {
      "name": "admin",
      "description": "Заявки на регистрацию, пользователи (RBAC), аудит и экспорт PDF/CSV"
    }
  ],
  "components": {
    "securitySchemes": {
      "BearerAuth": {
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "JWT",
        "description": "Вставьте access_token, полученный из POST /api/auth/login (без префикса Bearer)"
      },
      "ApiKeyAuth": {
        "type": "apiKey",
        "in": "header",
        "name": "X-API-Key"
      }
    }
  },
  "paths": {
    "/api/health": {
      "get": {
        "tags": [
          "system"
        ],
        "summary": "Проверка доступности API",
        "responses": {
          "200": {
            "description": "OK"
          }
        }
      }
    },
    "/api/stats/public": {
      "get": {
        "tags": [
          "public"
        ],
        "summary": "Публичная статистика для главной страницы",
        "responses": {
          "200": {
            "description": "Сводные показатели и команда"
          }
        }
      }
    },
    "/api/public/feed": {
      "get": {
        "tags": [
          "public"
        ],
        "summary": "Витрина верифицированных публикаций с целым SHA-256",
        "responses": {
          "200": {
            "description": "Список публикаций"
          }
        }
      }
    },
    "/api/ingest/publications": {
      "post": {
        "tags": [
          "public"
        ],
        "summary": "Внешний шлюз приёма новостей (X-API-Key)",
        "security": [
          {
            "ApiKeyAuth": []
          }
        ],
        "responses": {
          "201": {
            "description": "Публикация принята"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "title": {
                    "type": "string",
                    "example": "Заголовок новости"
                  },
                  "content": {
                    "type": "string",
                    "example": "Текст новости для проверки"
                  },
                  "url": {
                    "type": "string",
                    "example": "https://tass.ru/news/123"
                  },
                  "source_domain": {
                    "type": "string",
                    "example": "tass.ru"
                  }
                },
                "required": [
                  "title",
                  "content"
                ]
              }
            }
          }
        }
      }
    },
    "/api/auth/captcha": {
      "get": {
        "tags": [
          "auth"
        ],
        "summary": "Получить задачу Anti-Bot CAPTCHA",
        "responses": {
          "200": {
            "description": "Задача CAPTCHA"
          }
        }
      }
    },
    "/api/auth/captcha/verify": {
      "post": {
        "tags": [
          "auth"
        ],
        "summary": "Проверить ответ CAPTCHA",
        "responses": {
          "200": {
            "description": "CAPTCHA подтверждена"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "id": {
                    "type": "string",
                    "example": "captcha-id"
                  },
                  "answer": {
                    "type": "string",
                    "example": "42"
                  }
                },
                "required": [
                  "id",
                  "answer"
                ]
              }
            }
          }
        }
      }
    },
    "/api/auth/register": {
      "post": {
        "tags": [
          "auth"
        ],
        "summary": "Регистрация пользователя (отправляет 6-значный код на Email)",
        "responses": {
          "201": {
            "description": "Код отправлен на email"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "username": {
                    "type": "string",
                    "example": "editor_test"
                  },
                  "email": {
                    "type": "string",
                    "example": "editor@example.com"
                  },
                  "password": {
                    "type": "string",
                    "example": "StrongPass123!"
                  },
                  "captcha_token": {
                    "type": "string",
                    "example": "verified-captcha-token"
                  }
                },
                "required": [
                  "username",
                  "email",
                  "password"
                ]
              }
            }
          }
        }
      }
    },
    "/api/auth/verify-email": {
      "post": {
        "tags": [
          "auth"
        ],
        "summary": "Подтверждение Email 6-значным кодом после регистрации",
        "responses": {
          "200": {
            "description": "Email подтверждён, заявка отправлена админу"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "email": {
                    "type": "string",
                    "example": "editor@example.com"
                  },
                  "code": {
                    "type": "string",
                    "example": "123456"
                  }
                },
                "required": [
                  "email",
                  "code"
                ]
              }
            }
          }
        }
      }
    },
    "/api/auth/resend-code": {
      "post": {
        "tags": [
          "auth"
        ],
        "summary": "Повторная отправка 6-значного кода на Email",
        "responses": {
          "200": {
            "description": "Новый код отправлен"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "email": {
                    "type": "string",
                    "example": "editor@example.com"
                  },
                  "purpose": {
                    "type": "string",
                    "example": "register"
                  }
                },
                "required": [
                  "email"
                ]
              }
            }
          }
        }
      }
    },
    "/api/auth/login": {
      "post": {
        "tags": [
          "auth"
        ],
        "summary": "Вход в систему (JWT + Email 2FA + HttpOnly cookie)",
        "responses": {
          "200": {
            "description": "Выдан JWT"
          },
          "202": {
            "description": "Отправлен код Email 2FA"
          },
          "401": {
            "description": "Неверные данные"
          },
          "403": {
            "description": "Ожидает одобрения или заблокирован"
          },
          "429": {
            "description": "Блокировка Brute-Force"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "login": {
                    "type": "string",
                    "example": "admin_erdyneev"
                  },
                  "password": {
                    "type": "string",
                    "example": "password"
                  },
                  "email_code": {
                    "type": "string",
                    "example": ""
                  }
                },
                "required": [
                  "login",
                  "password"
                ]
              }
            }
          }
        }
      }
    },
    "/api/auth/logout": {
      "post": {
        "tags": [
          "auth"
        ],
        "summary": "Выход из системы (сброс refresh_token cookie)",
        "responses": {
          "200": {
            "description": "Сессия завершена"
          }
        }
      }
    },
    "/api/profile": {
      "get": {
        "tags": [
          "profile"
        ],
        "summary": "Профиль, статус Email 2FA, сессии и API-ключи",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Данные профиля"
          }
        }
      }
    },
    "/api/profile/2fa/toggle": {
      "post": {
        "tags": [
          "profile"
        ],
        "summary": "Включить или отключить Email 2FA",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Обновлено"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "enabled": {
                    "type": "boolean",
                    "example": true
                  }
                },
                "required": [
                  "enabled"
                ]
              }
            }
          }
        }
      }
    },
    "/api/profile/change-password": {
      "post": {
        "tags": [
          "profile"
        ],
        "summary": "Смена пароля с завершением старых сессий",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Пароль изменён"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "old_password": {
                    "type": "string",
                    "example": "OldPass123!"
                  },
                  "new_password": {
                    "type": "string",
                    "example": "NewPass123!"
                  }
                },
                "required": [
                  "old_password",
                  "new_password"
                ]
              }
            }
          }
        }
      }
    },
    "/api/profile/revoke-sessions": {
      "post": {
        "tags": [
          "profile"
        ],
        "summary": "Завершить все остальные активные сессии",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Сессии отозваны"
          }
        }
      }
    },
    "/api/profile/api-keys": {
      "post": {
        "tags": [
          "profile"
        ],
        "summary": "Создать API-ключ для Ingest API",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "201": {
            "description": "Ключ создан"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "name": {
                    "type": "string",
                    "example": "RSS Collector Key"
                  }
                },
                "required": [
                  "name"
                ]
              }
            }
          }
        }
      }
    },
    "/api/profile/api-keys/{id}": {
      "delete": {
        "tags": [
          "profile"
        ],
        "summary": "Отозвать API-ключ",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Ключ отозван"
          }
        }
      }
    },
    "/api/stats": {
      "get": {
        "tags": [
          "publications"
        ],
        "summary": "Расширенная аналитика дашборда (7 дней, статусы, роли, риски)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Статистика"
          }
        }
      }
    },
    "/api/publications": {
      "get": {
        "tags": [
          "publications"
        ],
        "summary": "Список публикаций с проверкой SHA-256",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Список публикаций"
          }
        },
        "parameters": [
          {
            "name": "status",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string"
            },
            "description": "Фильтр по статусу (pending, verified, rejected, flagged)"
          },
          {
            "name": "search",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string"
            },
            "description": "Поиск по заголовку или тексту"
          }
        ]
      },
      "post": {
        "tags": [
          "publications"
        ],
        "summary": "Добавить публикацию на проверку",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "201": {
            "description": "Создано"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "title": {
                    "type": "string",
                    "example": "Новая публикация на проверку"
                  },
                  "content": {
                    "type": "string",
                    "example": "Полный текст публикации..."
                  },
                  "url": {
                    "type": "string",
                    "example": "https://rbc.ru/news/1"
                  },
                  "source_id": {
                    "type": "string",
                    "example": ""
                  }
                },
                "required": [
                  "title",
                  "content"
                ]
              }
            }
          }
        }
      }
    },
    "/api/publications/{id}": {
      "put": {
        "tags": [
          "publications"
        ],
        "summary": "Редактировать публикацию (обновление SHA-256)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Обновлено"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "title": {
                    "type": "string",
                    "example": "Обновлённый заголовок"
                  },
                  "content": {
                    "type": "string",
                    "example": "Обновлённый текст публикации"
                  },
                  "url": {
                    "type": "string",
                    "example": "https://rbc.ru/news/1"
                  }
                },
                "required": [
                  "title",
                  "content"
                ]
              }
            }
          }
        }
      },
      "delete": {
        "tags": [
          "publications"
        ],
        "summary": "Удалить публикацию (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Удалено"
          }
        }
      }
    },
    "/api/publications/{id}/verify": {
      "patch": {
        "tags": [
          "publications"
        ],
        "summary": "Изменить статус верификации (admin, verifier)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Статус обновлён"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "status": {
                    "type": "string",
                    "example": "verified"
                  },
                  "comment": {
                    "type": "string",
                    "example": "Факты подтверждены"
                  }
                },
                "required": [
                  "status"
                ]
              }
            }
          }
        }
      }
    },
    "/api/publications/{id}/alert": {
      "post": {
        "tags": [
          "publications"
        ],
        "summary": "Тревожная кнопка: срочно открыть критический инцидент",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "201": {
            "description": "Инцидент создан"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "reason": {
                    "type": "string",
                    "example": "Обнаружена подмена контента / дезинформация"
                  }
                }
              }
            }
          }
        }
      }
    },
    "/api/publications/{id}/versions": {
      "get": {
        "tags": [
          "publications"
        ],
        "summary": "История версий и цепочка хэшей SHA-256",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "История версий"
          }
        }
      }
    },
    "/api/publications/sync-rss": {
      "post": {
        "tags": [
          "publications"
        ],
        "summary": "Запустить синхронизацию RSS-лент (admin, verifier)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Синхронизация завершена"
          }
        }
      }
    },
    "/api/sources": {
      "get": {
        "tags": [
          "sources"
        ],
        "summary": "Получить реестр источников СМИ",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Реестр источников"
          }
        }
      },
      "post": {
        "tags": [
          "sources"
        ],
        "summary": "Добавить источник СМИ (admin, verifier)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "201": {
            "description": "Создано"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "name": {
                    "type": "string",
                    "example": "ТАСС"
                  },
                  "domain": {
                    "type": "string",
                    "example": "tass.ru"
                  },
                  "rss_url": {
                    "type": "string",
                    "example": "https://tass.ru/rss/v2.xml"
                  },
                  "trust_score": {
                    "type": "integer",
                    "example": 90
                  }
                },
                "required": [
                  "name",
                  "domain"
                ]
              }
            }
          }
        }
      }
    },
    "/api/sources/{id}": {
      "patch": {
        "tags": [
          "sources"
        ],
        "summary": "Обновить доверие или карантин (admin, verifier)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Обновлено"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "trust_score": {
                    "type": "integer",
                    "example": 85
                  },
                  "is_quarantined": {
                    "type": "boolean",
                    "example": false
                  }
                }
              }
            }
          }
        }
      },
      "delete": {
        "tags": [
          "sources"
        ],
        "summary": "Удалить источник СМИ (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Удалено"
          }
        }
      }
    },
    "/api/incidents": {
      "get": {
        "tags": [
          "incidents"
        ],
        "summary": "Список инцидентов и комментариев",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Список инцидентов"
          }
        }
      },
      "post": {
        "tags": [
          "incidents"
        ],
        "summary": "Открыть инцидент (admin, verifier)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "201": {
            "description": "Создано"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "title": {
                    "type": "string",
                    "example": "Подозрение на фейковую публикацию"
                  },
                  "description": {
                    "type": "string",
                    "example": "Расхождение с первоисточником"
                  },
                  "severity": {
                    "type": "string",
                    "example": "high"
                  },
                  "publication_id": {
                    "type": "string",
                    "example": ""
                  }
                },
                "required": [
                  "title",
                  "severity"
                ]
              }
            }
          }
        }
      }
    },
    "/api/incidents/{id}": {
      "patch": {
        "tags": [
          "incidents"
        ],
        "summary": "Обновить статус и решение инцидента (admin, verifier)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Обновлено"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "status": {
                    "type": "string",
                    "example": "resolved"
                  },
                  "resolution": {
                    "type": "string",
                    "example": "Источник переведён в карантин"
                  }
                },
                "required": [
                  "status"
                ]
              }
            }
          }
        }
      }
    },
    "/api/incidents/{id}/comments": {
      "post": {
        "tags": [
          "incidents"
        ],
        "summary": "Добавить комментарий к инциденту",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "201": {
            "description": "Добавлено"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "content": {
                    "type": "string",
                    "example": "Проведена дополнительная проверка"
                  }
                },
                "required": [
                  "content"
                ]
              }
            }
          }
        }
      }
    },
    "/api/rules": {
      "get": {
        "tags": [
          "rules"
        ],
        "summary": "Список правил детекции дезинформации",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Правила"
          }
        }
      },
      "post": {
        "tags": [
          "rules"
        ],
        "summary": "Добавить правило детекции (admin, verifier)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "201": {
            "description": "Создано"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "name": {
                    "type": "string",
                    "example": "Кликбейт-маркер"
                  },
                  "pattern": {
                    "type": "string",
                    "example": "срочно|шок|сенсация"
                  },
                  "severity": {
                    "type": "string",
                    "example": "medium"
                  },
                  "description": {
                    "type": "string",
                    "example": "Выявление манипулятивных заголовков"
                  }
                },
                "required": [
                  "name",
                  "pattern"
                ]
              }
            }
          }
        }
      }
    },
    "/api/rules/{id}/toggle": {
      "patch": {
        "tags": [
          "rules"
        ],
        "summary": "Включить/отключить правило (admin, verifier)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Переключено"
          }
        }
      }
    },
    "/api/rules/{id}": {
      "delete": {
        "tags": [
          "rules"
        ],
        "summary": "Удалить правило (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Удалено"
          }
        }
      }
    },
    "/api/analyze": {
      "post": {
        "tags": [
          "rules"
        ],
        "summary": "Экспресс-анализ текста и URL на риск дезинформации",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Результат анализа"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "text": {
                    "type": "string",
                    "example": "Текст новости для экспресс-анализа"
                  },
                  "url": {
                    "type": "string",
                    "example": "https://example.com/news/1"
                  }
                },
                "required": [
                  "text"
                ]
              }
            }
          }
        }
      }
    },
    "/api/admin/requests": {
      "get": {
        "tags": [
          "admin"
        ],
        "summary": "Заявки пользователей на регистрацию (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Список заявок"
          }
        }
      }
    },
    "/api/admin/requests/{id}/approve": {
      "post": {
        "tags": [
          "admin"
        ],
        "summary": "Одобрить заявку с назначением роли (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Одобрено"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "role": {
                    "type": "string",
                    "example": "editor"
                  }
                },
                "required": [
                  "role"
                ]
              }
            }
          }
        }
      }
    },
    "/api/admin/users": {
      "get": {
        "tags": [
          "admin"
        ],
        "summary": "Список всех пользователей и статус Email 2FA (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Пользователи"
          }
        }
      }
    },
    "/api/admin/users/{id}/role": {
      "patch": {
        "tags": [
          "admin"
        ],
        "summary": "Изменить роль пользователя (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Роль изменена"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "role": {
                    "type": "string",
                    "example": "verifier"
                  }
                },
                "required": [
                  "role"
                ]
              }
            }
          }
        }
      }
    },
    "/api/admin/users/{id}/status": {
      "patch": {
        "tags": [
          "admin"
        ],
        "summary": "Заблокировать / разблокировать аккаунт (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Статус обновлён"
          }
        },
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "is_active": {
                    "type": "boolean",
                    "example": true
                  }
                },
                "required": [
                  "is_active"
                ]
              }
            }
          }
        }
      }
    },
    "/api/admin/users/{id}": {
      "delete": {
        "tags": [
          "admin"
        ],
        "summary": "Удалить пользователя или отклонить заявку (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "Удалено"
          }
        }
      }
    },
    "/api/admin/audit": {
      "get": {
        "tags": [
          "admin"
        ],
        "summary": "Журнал аудита безопасности (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Журнал событий"
          }
        },
        "parameters": [
          {
            "name": "category",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string"
            },
            "description": "Категория событий (security, publication, admin)"
          },
          {
            "name": "action",
            "in": "query",
            "required": false,
            "schema": {
              "type": "string"
            },
            "description": "Тип события (LOGIN_FAILED, LOGIN_BLOCKED и др.)"
          }
        ]
      }
    },
    "/api/admin/audit/export/pdf": {
      "get": {
        "tags": [
          "admin"
        ],
        "summary": "Скачать журнал аудита в PDF (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "PDF-файл"
          }
        }
      }
    },
    "/api/admin/alerts": {
      "get": {
        "tags": [
          "admin"
        ],
        "summary": "Активные предупреждения безопасности (только admin)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "Алерты"
          }
        }
      }
    },
    "/api/reports/export": {
      "get": {
        "tags": [
          "admin"
        ],
        "summary": "Скачать подписанный CSV-отчёт публикаций (admin, verifier)",
        "security": [
          {
            "BearerAuth": []
          }
        ],
        "responses": {
          "200": {
            "description": "CSV-файл"
          }
        }
      }
    }
  }
}`

const swaggerUIHTML = `<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>MediaGuard API — Swagger UI</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5.17.14/swagger-ui.css" />
  <style>body { margin: 0; background: #f8fafc; }</style>
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5.17.14/swagger-ui-bundle.js"></script>
  <script src="https://unpkg.com/swagger-ui-dist@5.17.14/swagger-ui-standalone-preset.js"></script>
  <script>
    window.onload = function() {
      window.ui = SwaggerUIBundle({
        url: '/api/openapi.json',
        dom_id: '#swagger-ui',
        deepLinking: true,
        docExpansion: 'list',
        presets: [SwaggerUIBundle.presets.apis, SwaggerUIStandalonePreset],
        layout: 'BaseLayout'
      });
    };
  </script>
</body>
</html>
`

func registerOpenAPIRoutes(r *gin.Engine, api *gin.RouterGroup) {
	serveSpec := func(c *gin.Context) {
		c.Data(http.StatusOK, "application/json; charset=utf-8", []byte(openAPISpecJSON))
	}
	serveDocs := func(c *gin.Context) {
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(swaggerUIHTML))
	}

	api.GET("/openapi.json", serveSpec)
	api.GET("/docs", serveDocs)
	api.GET("/docs/", serveDocs)
	r.GET("/openapi.json", serveSpec)
	r.GET("/docs", serveDocs)
	r.GET("/docs/", serveDocs)
}
