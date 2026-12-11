-- 教材用の架空データ。実在の組織・人物・機器とは関係ありません。
-- edge    : 境界セキュリティ機器（教材用）の管理データ
-- bizcore : 社内メインサーバに相当する業務データ（機器から届いてはいけない領域）

CREATE SCHEMA edge;
CREATE SCHEMA bizcore;

CREATE TABLE edge.edge_admins (
    admin_id     SERIAL PRIMARY KEY,
    username     TEXT NOT NULL UNIQUE,
    profile      TEXT NOT NULL CHECK (profile IN ('super_admin', 'read_only')),
    token_sha256 TEXT NOT NULL,
    created_via  TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 保守ベンダーが運用する管理者と、閲覧専用の管理者（デモ用固定トークンの SHA-256 のみ保存）
INSERT INTO edge.edge_admins (username, profile, token_sha256, created_via) VALUES
    ('vendor_ops',   'super_admin', encode(sha256(convert_to('tok_vendor_ops_demo_0001', 'UTF8')), 'hex'), 'initial_setup'),
    ('lab_readonly', 'read_only',   encode(sha256(convert_to('tok_readonly_demo_0002', 'UTF8')), 'hex'),   'initial_setup');

-- 管理者アカウントの作成・変更・拒否を残す監査表（main ではアプリが何も書き込まない）
CREATE TABLE edge.mgmt_audit_events (
    event_id    BIGSERIAL PRIMARY KEY,
    actor_admin TEXT,
    action      TEXT NOT NULL,
    target_ref  TEXT NOT NULL,
    decision    TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE bizcore.customer_records (
    customer_id    SERIAL PRIMARY KEY,
    full_name      TEXT NOT NULL,
    postal_address TEXT NOT NULL,
    phone          TEXT NOT NULL,
    email          TEXT NOT NULL,
    contract_note  TEXT NOT NULL
);

INSERT INTO bizcore.customer_records (full_name, postal_address, phone, email, contract_note) VALUES
    ('山田 太郎', '東京都サンプル区サンプル町1-2-3', '090-0000-0011', 'taro.yamada@example.invalid',  '保守契約あり（架空）'),
    ('佐藤 花子', '東京都サンプル区サンプル町4-5-6', '090-0000-0022', 'hanako.sato@example.invalid', '見積もり中（架空）'),
    ('鈴木 一郎', '東京都サンプル区サンプル町7-8-9', '090-0000-0033', 'ichiro.suzuki@example.invalid', '契約終了（架空）');

-- [層4] 境界機器のアプリ接続ロールは最小権限にする。
--   - SUPERUSER / CREATEDB / CREATEROLE なし
--   - 業務データ（bizcore）には一切届かない（スキーマの USAGE を与えない）
--   - 管理者表は参照と追加だけ（変更・削除は不可）
--   - 監査表は追記だけ（参照・変更・削除は不可）
CREATE ROLE edge_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'edge_app_demo_pass';

REVOKE ALL ON DATABASE edge_lab FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA edge FROM PUBLIC;
REVOKE ALL ON SCHEMA bizcore FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA edge FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA bizcore FROM PUBLIC;

GRANT CONNECT ON DATABASE edge_lab TO edge_app;
GRANT USAGE ON SCHEMA edge TO edge_app;
GRANT SELECT (admin_id, username, profile, token_sha256, created_via), INSERT (username, profile, token_sha256, created_via)
    ON edge.edge_admins TO edge_app;
GRANT USAGE ON SEQUENCE edge.edge_admins_admin_id_seq TO edge_app;
GRANT INSERT (actor_admin, action, target_ref, decision) ON edge.mgmt_audit_events TO edge_app;
GRANT USAGE ON SEQUENCE edge.mgmt_audit_events_event_id_seq TO edge_app;
