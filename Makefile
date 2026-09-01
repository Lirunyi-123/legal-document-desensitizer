# 法律文书脱敏工具 — 常用命令
# 用法：make help

SKILL_NAME := legal-document-desensitizer
SKILL_DIR  ?= $(HOME)/.codex/skills/$(SKILL_NAME)

.PHONY: help install install-skill link test evaluate selfcheck

help: ## 显示可用命令
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  make %-14s %s\n", $$1, $$2}'

install: ## 安装 Python 依赖（jieba / docx / PDF / xlsx / 加密）
	pip3 install -r requirements.txt

link: ## 软链为全局命令 desensitize（~/.local/bin 须在 PATH）
	ln -sf "$(CURDIR)/desensitize.py" "$(HOME)/.local/bin/desensitize"
	@echo "已链接：$(HOME)/.local/bin/desensitize -> $(CURDIR)/desensitize.py"

install-skill: ## 把 SKILL.md 注册为本机 skill（默认 $(SKILL_DIR)）
	mkdir -p "$(SKILL_DIR)"
	cp SKILL.md "$(SKILL_DIR)/SKILL.md"
	@echo "已安装：$(SKILL_DIR)/SKILL.md"
	@echo "覆盖安装到别处：make install-skill SKILL_DIR=/path/to/dir"

test: ## 全量单元测试（217 项）
	python3 -m unittest test_desensitize test_llm_layer

evaluate: ## 红队评测（默认 tests/红队语料库.jsonl）
	python3 evaluate.py

selfcheck: ## 一键自检（文件 / 测试 / 评测 / 还原）
	python3 selfcheck.py
