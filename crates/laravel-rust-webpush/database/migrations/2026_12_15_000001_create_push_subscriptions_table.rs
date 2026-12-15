use laravel::db::{Driver, Transaction};

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    let owner_collation = match tx.driver() {
        Driver::MySql => Some("utf8mb4_0900_bin"),
        Driver::MariaDb => Some("utf8mb4_nopad_bin"),
        _ => None,
    };
    tx.schema()
        .create("push_subscriptions", |table| {
            table.id();
            for owner_column in ["subscribable_type", "subscribable_id"] {
                let column = table.string(owner_column);
                if let Some(collation) = owner_collation {
                    column.charset("utf8mb4").collation(collation);
                }
            }
            table
                .index(["subscribable_type", "subscribable_id"])
                .name("push_subscriptions_subscribable_morph_idx");
            let endpoint = table.string("endpoint").length(1024).unique();
            if owner_collation.is_some() {
                endpoint.charset("ascii").collation("ascii_bin");
            }
            table.string("public_key").nullable();
            table.text("auth_token").nullable();
            table.big_integer("generation").default(1);
            table.string("content_encoding").nullable();
            table.timestamps();
        })
        .await
}
