-- 教材用の模擬ファイル転送サービス（架空データのみ）。
-- 実在するサービスの画面・設定名・URL の形を写したものではありません。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

-- 社内の利用者（送り手・宛先・宛先でない社員）
CREATE TABLE lab_users (
    user_id      INTEGER PRIMARY KEY,
    login_name   TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    department   TEXT NOT NULL,
    api_key      TEXT NOT NULL UNIQUE
);

-- 共有リンク（ファイル本体も教材を小さくするためここに持つ）
-- solution の設定：
--   新しい共有は restricted（送り手と宛先だけ）が既定。public / internal は過去の行に残るだけで、取得の判定には使わない
--   expires_at は必須（既定60分）、revoked_at が入った共有は取得できない
CREATE TABLE file_shares (
    share_id               SERIAL PRIMARY KEY,
    share_token            TEXT NOT NULL UNIQUE,
    owner_user_id          INTEGER NOT NULL REFERENCES lab_users(user_id),
    file_name              TEXT NOT NULL,
    content                TEXT NOT NULL,
    contains_personal_data BOOLEAN NOT NULL DEFAULT TRUE,
    visibility             TEXT NOT NULL DEFAULT 'restricted' CHECK (visibility IN ('public', 'internal', 'restricted')),
    expires_at             TIMESTAMPTZ NOT NULL DEFAULT now() + interval '60 minutes',
    revoked_at             TIMESTAMPTZ,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 宛先（solution では取得の判定に使う）
CREATE TABLE share_recipients (
    share_id INTEGER NOT NULL REFERENCES file_shares(share_id) ON DELETE CASCADE,
    user_id  INTEGER NOT NULL REFERENCES lab_users(user_id),
    PRIMARY KEY (share_id, user_id)
);

-- ダウンロードの記録（solution では許可・拒否の両方を書く。アプリのロールは追記だけ）
CREATE TABLE download_audit_logs (
    log_id        BIGSERIAL PRIMARY KEY,
    actor_user_id INTEGER,
    share_id      INTEGER,
    decision      TEXT NOT NULL,
    status_code   INTEGER NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_users (user_id, login_name, display_name, department, api_key) VALUES
    (1, 'yamada', '山田 太郎', 'データ抽出担当（送り手）', 'demo_tok_owner'),
    (2, 'sato',   '佐藤 花子', '配信担当（宛先）',         'demo_tok_recipient'),
    (3, 'suzuki', '鈴木 一郎', '別部署（宛先ではない）',   'demo_tok_other');

-- 1: 配信希望者の抽出ファイル（公開設定 public のまま共有された状態）
INSERT INTO file_shares (share_id, share_token, owner_user_id, file_name, content, visibility, expires_at) VALUES
    (1, 'lnk-nl-0902a', 1, 'newsletter_optin_extract.csv',
     E'user_id,email,newsletter_opt_in\nLAB-U-0001,member0001@example.invalid,希望する\nLAB-U-0002,member0002@example.invalid,希望する\nLAB-U-0003,member0003@example.invalid,希望する\nLAB-U-0004,member0004@example.invalid,希望する\nLAB-U-0005,member0005@example.invalid,希望する\n',
     'public', now() + interval '7 days');

-- 2: 社内連絡先（internal。宛先は佐藤 花子だけのつもりだが、main ではログインした社員なら誰でも取れる）
INSERT INTO file_shares (share_id, share_token, owner_user_id, file_name, content, visibility, expires_at) VALUES
    (2, 'lnk-contact-0902b', 1, 'internal_contacts.csv',
     E'氏名,住所,電話番号\n山田 太郎,東京都サンプル区1-1-1,090-0000-0011\n佐藤 花子,東京都サンプル区2-2-2,090-0000-0022\n',
     'internal', now() + interval '7 days');

-- 3: 期限切れの古い抽出ファイル（main では期限を過ぎても取れる）
INSERT INTO file_shares (share_id, share_token, owner_user_id, file_name, content, visibility, expires_at) VALUES
    (3, 'lnk-old-0826c', 1, 'expired_extract_0826.csv',
     E'user_id,email,newsletter_opt_in\nLAB-U-0101,member0101@example.invalid,希望しない\n',
     'internal', now() - interval '1 day');

SELECT setval('file_shares_share_id_seq', 100);

INSERT INTO share_recipients (share_id, user_id) VALUES (1, 2), (2, 2), (3, 2);

-- solution のアプリ接続ロール：必要な列と操作だけ
REVOKE ALL ON DATABASE lab_transfer FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_transfer TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT (user_id, display_name, api_key) ON lab_users TO lab_app;
GRANT SELECT, INSERT ON file_shares TO lab_app;
GRANT UPDATE (revoked_at) ON file_shares TO lab_app;
GRANT SELECT, INSERT ON share_recipients TO lab_app;
GRANT INSERT ON download_audit_logs TO lab_app;
GRANT USAGE ON SEQUENCE file_shares_share_id_seq, download_audit_logs_log_id_seq TO lab_app;
