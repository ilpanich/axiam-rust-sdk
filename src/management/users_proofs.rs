//! The two MFA removals with the proofs of contract 1.77 (CONTRACT.md §5.2
//! rule 4). Written by hand: the generated methods take `current_password`.

use serde_json::{Map, Value};
use uuid::Uuid;

use crate::AxiamError;
use crate::management::ops::users::Users;
use crate::management::request::{Call, Verb, path_segment};
use crate::rest::{LinkProof, SecondFactorProof};

fn proofs(proof: Option<&LinkProof>, factor: Option<&SecondFactorProof>) -> Option<Value> {
    let (current_password, step_up_token) = LinkProof::parts(proof);
    let mut body = Map::new();
    let members = [
        ("current_password", current_password.map(Value::String)),
        ("step_up_token", step_up_token.map(Value::String)),
        ("factor_proof", factor.map(SecondFactorProof::wire)),
    ];
    for (name, value) in members {
        if let Some(value) = value {
            body.insert(name.into(), value);
        }
    }
    (!body.is_empty()).then_some(Value::Object(body))
}

impl Users<'_> {
    /// [`Self::delete_mfa_method`] with a first proof and, when the account has
    /// a second factor, a proof of it. Sent once.
    pub async fn delete_mfa_method_with_proof(
        &self,
        user_id: Uuid,
        method_id: &str,
        proof: Option<&LinkProof>,
        factor: Option<&SecondFactorProof>,
    ) -> Result<(), AxiamError> {
        let method_id = path_segment("users.delete_mfa_method", "method_id", method_id)?;
        let call = Call {
            operation: "users.delete_mfa_method",
            verb: Verb::Delete,
            path_template: "/api/v1/users/{user_id}/mfa-methods/{method_id}",
            path: format!("/api/v1/users/{user_id}/mfa-methods/{method_id}"),
            query: &[],
        };
        self.client
            .management_send_no_content(call, proofs(proof, factor).as_ref())
            .await
    }

    /// [`Self::reset_mfa`] with a first proof and, when the account has a second
    /// factor, a proof of it. Sent once.
    pub async fn reset_mfa_with_proof(
        &self,
        user_id: Uuid,
        proof: Option<&LinkProof>,
        factor: Option<&SecondFactorProof>,
    ) -> Result<(), AxiamError> {
        let call = Call {
            operation: "users.reset_mfa",
            verb: Verb::Post,
            path_template: "/api/v1/users/{user_id}/reset-mfa",
            path: format!("/api/v1/users/{user_id}/reset-mfa"),
            query: &[],
        };
        self.client
            .management_send_no_content(call, proofs(proof, factor).as_ref())
            .await
    }
}
