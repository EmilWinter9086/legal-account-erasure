use legal_account_erasure::{
    should_delete_account, InfraiClient, MatterIntake, SignedDocumentDelivery,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let user_id = std::env::var("INFRAI_DEMO_USER_ID")
        .map_err(|_| "INFRAI_DEMO_USER_ID is required; use a disposable test user")?;
    let key_id = std::env::var("INFRAI_DEMO_KEY_ID")
        .map_err(|_| "INFRAI_DEMO_KEY_ID is required; create a disposable key first")?;
    let matter = MatterIntake {
        matter_id: "M-104".into(),
        client_email: "client@example.test".into(),
        deadline: "2026-11-01".into(),
    };
    let delivery = SignedDocumentDelivery {
        document_id: "DOC-7".into(),
        recipient: matter.client_email.clone(),
        signed_url: "https://docs.example.test/DOC-7".into(),
    };
    println!(
        "matter {} delivers {} to {}",
        matter.matter_id, delivery.document_id, delivery.recipient
    );
    if !should_delete_account(true, &matter) {
        println!("account retained");
        return Ok(());
    }
    let client = match InfraiClient::from_env() {
        Ok(client) => client,
        Err(error) => {
            eprintln!("{error}");
            return Err(error.to_string().into());
        }
    };
    let runtime = tokio::runtime::Runtime::new().expect("create Tokio runtime");
    match runtime.block_on(client.revoke_account(&user_id, &key_id)) {
        Ok(receipt) => println!(
            "revocation completed for {}: revoked {} sessions and key {}; {}",
            receipt.user_id, receipt.revoked_sessions, receipt.revoked_key, receipt.follow_up
        ),
        Err(error) => return Err(format!("deletion rejected: {error}").into()),
    }
    Ok(())
}
