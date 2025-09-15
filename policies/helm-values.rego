# Conftest policy for Helm values.yaml validation
package main

import rego.v1

# イメージリポジトリの許可リスト
allowed_registries := [
    "your-ecr-registry.amazonaws.com",
    "gcr.io/your-project",
    "docker.io/your-org"
]

# 禁止されたタグ
forbidden_tags := ["latest", "main", "master", "dev"]

# イメージリポジトリが許可された Registry からのものか確認
deny contains msg if {
    repository := input.image.repository
    not any_registry_allowed(repository)
    msg := sprintf("Image repository '%s' is not from an allowed registry. Allowed: %v", [repository, allowed_registries])
}

# Helper function to check if repository is from allowed registry
any_registry_allowed(repository) if {
    some registry in allowed_registries
    startswith(repository, registry)
}

# 禁止されたタグの使用をチェック
deny contains msg if {
    tag := input.image.tag
    tag in forbidden_tags
    msg := sprintf("Image tag '%s' is forbidden. Avoid using: %v", [tag, forbidden_tags])
}

# タグが空でないことを確認
deny contains msg if {
    not input.image.tag
    msg := "Image tag is required and cannot be empty"
}

# タグがセマンティックバージョニングまたはSHAハッシュの形式かチェック
deny contains msg if {
    tag := input.image.tag
    not is_valid_tag_format(tag)
    msg := sprintf("Image tag '%s' should follow semantic versioning (e.g., v1.2.3) or be a SHA hash", [tag])
}

# Valid tag format check
is_valid_tag_format(tag) if {
    # Semantic versioning pattern (v1.2.3, 1.2.3, v1.2.3-alpha.1, etc.)
    regex.match(`^v?\d+\.\d+\.\d+(-[a-zA-Z0-9.-]+)?$`, tag)
}

is_valid_tag_format(tag) if {
    # SHA hash pattern (at least 7 characters, up to 40 for full SHA-1)
    regex.match(`^[a-f0-9]{7,40}$`, tag)
}

is_valid_tag_format(tag) if {
    # Build number pattern (build-123, 20231201-142530, etc.)
    regex.match(`^(build-\d+|pr-\d+|\d{8}-\d{6})$`, tag)
}

# リポジトリ名が空でないことを確認
deny contains msg if {
    not input.image.repository
    msg := "Image repository is required and cannot be empty"
}

# セキュリティ設定の確認（存在する場合）
deny contains msg if {
    input.securityContext.runAsRoot == true
    msg := "Container should not run as root user"
}

# リソース制限の確認（推奨）
warn contains msg if {
    not input.resources.limits
    msg := "Resource limits are recommended for production deployments"
}

warn contains msg if {
    not input.resources.requests
    msg := "Resource requests are recommended for proper scheduling"
}