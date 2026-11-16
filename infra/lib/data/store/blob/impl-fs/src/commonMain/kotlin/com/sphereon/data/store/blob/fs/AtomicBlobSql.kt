/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

/** One schema and query owner shared by JVM JDBC and Android SQLite adapters. */
internal object AtomicBlobSql {
    const val CREATE_BLOB = "CREATE TABLE filesystem_blob (path TEXT PRIMARY KEY NOT NULL, revision INTEGER NOT NULL CHECK(revision > 0), content_type TEXT, size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0), body BLOB, legacy_path TEXT, tombstone INTEGER NOT NULL DEFAULT 0 CHECK(tombstone IN (0,1)), created_at_ms INTEGER, modified_at_ms INTEGER, CHECK ((tombstone = 1 AND body IS NULL AND legacy_path IS NULL AND size_bytes = 0) OR (tombstone = 0 AND ((body IS NOT NULL AND legacy_path IS NULL) OR (body IS NULL AND legacy_path IS NOT NULL)))))"
    const val CREATE_LAYOUT = "CREATE TABLE filesystem_layout (singleton INTEGER PRIMARY KEY CHECK(singleton=1), schema_version INTEGER NOT NULL CHECK(schema_version=1), legacy_root TEXT NOT NULL, atomic_root TEXT NOT NULL, migration_id TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, excluded_prefixes TEXT NOT NULL)"
    const val GET_LAYOUT = "SELECT legacy_root,atomic_root,migration_id,manifest_sha256,excluded_prefixes FROM filesystem_layout WHERE singleton=1"
    const val CREATE_LAYOUT_ROW = "INSERT INTO filesystem_layout(singleton,schema_version,legacy_root,atomic_root,migration_id,manifest_sha256,excluded_prefixes) VALUES(1,1,?,?,?,?,?)"
    const val COUNT = "SELECT count(*) FROM filesystem_blob"
    const val CREATE_SEED = "INSERT INTO filesystem_blob(path,revision,content_type,size_bytes,body,legacy_path,tombstone,created_at_ms,modified_at_ms) VALUES(?,?,?,?,NULL,?,0,?,?)"
    const val GET = "SELECT path,revision,content_type,size_bytes,body,legacy_path,tombstone,created_at_ms,modified_at_ms FROM filesystem_blob WHERE path=?"
    const val RANGE = "SELECT substr(body,?,?) FROM filesystem_blob WHERE path=? AND revision=? AND tombstone=0 AND body IS NOT NULL"
    const val STAT = "SELECT path,revision,content_type,size_bytes,legacy_path,tombstone,created_at_ms,modified_at_ms FROM filesystem_blob WHERE path=?"
    const val CREATE = "INSERT OR IGNORE INTO filesystem_blob(path,revision,content_type,size_bytes,body,legacy_path,tombstone,created_at_ms,modified_at_ms) VALUES(?,1,?,?,?,NULL,0,CAST(strftime('%s','now') AS INTEGER)*1000,CAST(strftime('%s','now') AS INTEGER)*1000)"
    const val REPLACE = "UPDATE filesystem_blob SET revision=revision+1,content_type=?,size_bytes=?,body=?,legacy_path=NULL,created_at_ms=CASE WHEN tombstone=1 THEN CAST(strftime('%s','now') AS INTEGER)*1000 ELSE created_at_ms END,modified_at_ms=CAST(strftime('%s','now') AS INTEGER)*1000,tombstone=0 WHERE path=? AND revision=? AND revision<9223372036854775807"
    const val DELETE = "UPDATE filesystem_blob SET revision=revision+1,size_bytes=0,body=NULL,legacy_path=NULL,tombstone=1 WHERE path=? AND revision=? AND tombstone=0 AND revision<9223372036854775807"
    const val LIST = "SELECT path,revision,content_type,size_bytes,legacy_path,created_at_ms,modified_at_ms FROM filesystem_blob WHERE tombstone=0 AND path>=? ORDER BY path LIMIT ?"
}
