use attic_server::database::migration::{MigrationTrait, Migrator, MigratorTrait};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, DbBackend, Statement};

async fn index_columns(db: &DatabaseConnection) -> Vec<String> {
    db.query_all_raw(Statement::from_string(
        db.get_database_backend(),
        match db.get_database_backend() {
            DbBackend::Sqlite => "PRAGMA index_info('idx-object-nar-id')",
            DbBackend::Postgres => {
                "SELECT a.attname AS name FROM pg_index i \
                 JOIN pg_class c ON c.oid = i.indexrelid \
                 JOIN pg_attribute a ON a.attrelid = i.indrelid \
                 AND a.attnum = ANY(i.indkey) \
                 WHERE c.relname = 'idx-object-nar-id'"
            }
            backend => panic!("Unsupported test backend: {backend:?}"),
        },
    ))
    .await
    .unwrap()
    .into_iter()
    .map(|column| column.try_get("", "name").unwrap())
    .collect()
}

struct CacheSchema;

#[async_trait::async_trait]
impl MigratorTrait for CacheSchema {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        let mut migrations = Migrator::migrations();
        let index = migrations.pop().unwrap();
        assert_eq!(index.name(), "m20261101_000001_add_object_nar_id_index");
        migrations
    }
}

#[tokio::test]
async fn object_nar_index_migration() {
    let db = Database::connect(
        std::env::var("ATTIC_TEST_DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned()),
    )
    .await
    .unwrap();

    let names: Vec<_> = Migrator::migrations()
        .iter()
        .map(|migration| migration.name().to_owned())
        .collect();
    assert_eq!(
        names
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        names.len()
    );
    assert!(
        names[..names.len() - 1]
            .iter()
            .all(|name| name < names.last().unwrap())
    );

    CacheSchema::up(&db, None).await.unwrap();
    assert!(index_columns(&db).await.is_empty());
    let pending = Migrator::get_pending_migrations(&db).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].name(),
        "m20261101_000001_add_object_nar_id_index"
    );

    Migrator::up(&db, None).await.unwrap();
    assert_eq!(index_columns(&db).await, ["nar_id"]);

    Migrator::down(&db, Some(1)).await.unwrap();
    assert!(index_columns(&db).await.is_empty());
    db.execute_unprepared("CREATE INDEX \"idx-object-nar-id\" ON object(nar_id)")
        .await
        .unwrap();
    Migrator::up(&db, None).await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    assert_eq!(index_columns(&db).await, ["nar_id"]);
    assert!(
        Migrator::get_pending_migrations(&db)
            .await
            .unwrap()
            .is_empty()
    );

    Migrator::down(&db, Some(1)).await.unwrap();
    assert!(index_columns(&db).await.is_empty());
}
