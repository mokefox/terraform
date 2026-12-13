package terraform.supply_chain

# 1. Provider バージョンの厳密な固定 (HCSEC-2026-64 サプライチェーン攻撃対策)
# 侵害された署名鍵で将来のパッチ/マイナーバージョンが配信されるリスクを防ぐため、
# "~>" や ">=" のみの浮動指定を禁止し、"=" による厳密固定（または "<=" 上限付き）を強制します
deny[msg] {
	provider := input.configuration.provider_config[name]
	version := provider.version_constraint
	contains(version, "~>")
	msg := sprintf("Provider '%s' uses floating constraint '%s' (vulnerable to HCSEC-2026-64). Pin exact version with '=' or explicit '<=' upper bound.", [name, version])
}

deny[msg] {
	provider := input.configuration.provider_config[name]
	version := provider.version_constraint
	contains(version, ">=")
	not contains(version, "<=")
	msg := sprintf("Provider '%s' uses unbounded constraint '%s'. Pin exact version with '=' or add explicit '<=' upper bound.", [name, version])
}

deny[msg] {
	provider := input.configuration.provider_config[name]
	not provider.version_constraint
	msg := sprintf("Provider '%s' has no version_constraint. Pin exact version with '=' to prevent supply-chain drift.", [name])
}

# 2. 信頼できない Module ソースの禁止
# パブリックなレジストリを直接参照せず、組織で管理されたソース（GitHub Enterpriseなど）を推奨
allowed_module_sources := ["github.com/Atsushi-Hasegawa/", "./modules/"]

deny[msg] {
	module := input.configuration.root_module.module_calls[_]
	source := module.source
	
	# 許可されたソースリストのいずれにも合致しない場合
	matches := [s | s := allowed_module_sources[_]; contains(source, s)]
	count(matches) == 0
	msg := sprintf("Module '%s' uses an unauthorized source '%s'. Use internal modules or approved GitHub repositories.", [module.name, source])
}

# 3. 変数への機密情報ベタ書きチェック
# 変数名に password, secret, token, key が含まれ、かつデフォルト値が設定されている場合に検知
deny[msg] {
	variable := input.configuration.root_module.variables[_]
	
	# 機密情報を示唆する名前
	sensitive_pattern := ["password", "secret", "token", "key"]
	contains_sensitive_name := [p | p := sensitive_pattern[_]; contains(lower(variable.name), p)]
	count(contains_sensitive_name) > 0
	
	# default 値が設定されている (ベタ書き)
	variable.default_value != null
	msg := sprintf("Variable '%s' appears to contain a hardcoded secret in its default value. Use a secrets manager or environment variables.", [variable.name])
}
