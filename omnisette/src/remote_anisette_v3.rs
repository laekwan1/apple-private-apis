
// Implementing the SideStore Anisette v3 protocol

use std::{collections::HashMap, fs, io::Cursor, path::PathBuf};

use base64::engine::general_purpose;
use chrono::{DateTime, SubsecRound, Utc};
use log::debug;
use plist::{Data, Dictionary};
use reqwest::{Client, ClientBuilder, RequestBuilder};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use rand::Rng;
use sha2::{Sha256, Digest};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use uuid::Uuid;
use futures_util::{stream::StreamExt, SinkExt};
use std::fmt::Write;
use base64::Engine;
use async_trait::async_trait;

use crate::{anisette_headers_provider::AnisetteHeadersProvider, AnisetteError};


fn plist_to_string<T: serde::Serialize>(value: &T) -> Result<String, plist::Error> {
    plist_to_buf(value).map(|val| String::from_utf8(val).unwrap())
}

fn plist_to_buf<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, plist::Error> {
    let mut buf: Vec<u8> = Vec::new();
    let writer = Cursor::new(&mut buf);
    plist::to_writer_xml(writer, &value)?;
    Ok(buf)
}

fn bin_serialize<S>(x: &[u8], s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    s.serialize_bytes(x)
}

fn bin_serialize_opt<S>(x: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    x.clone().map(|i| Data::new(i)).serialize(s)
}

fn bin_deserialize_opt<'de, D>(d: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    let s: Option<Data> = Deserialize::deserialize(d)?;
    Ok(s.map(|i| i.into()))
}

fn bin_deserialize_16<'de, D>(d: D) -> Result<[u8; 16], D::Error>
where
    D: Deserializer<'de>,
{
    let s: Data = Deserialize::deserialize(d)?;
    let s: Vec<u8> = s.into();
    Ok(s.try_into().unwrap())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        write!(&mut s, "{:02x}", b).unwrap();
    }
    s
}
fn base64_encode(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

fn base64_decode(data: &str) -> Vec<u8> {
    general_purpose::STANDARD.decode(data.trim()).unwrap()
}



#[derive(Deserialize)]
struct AnisetteClientInfo {
    client_info: String,
    user_agent: String,
}

#[derive(Serialize, Deserialize)]
pub struct AnisetteState {
    #[serde(serialize_with = "bin_serialize", deserialize_with = "bin_deserialize_16")]
    keychain_identifier: [u8; 16],
    #[serde(serialize_with = "bin_serialize_opt", deserialize_with = "bin_deserialize_opt")]
    adi_pb: Option<Vec<u8>>,
}

impl Default for AnisetteState {
    fn default() -> Self {
        AnisetteState {
            keychain_identifier: rand::thread_rng().gen::<[u8; 16]>(),
            adi_pb: None
        }
    }
}

impl AnisetteState {
    pub fn new() -> AnisetteState {
        AnisetteState::default()
    }

    pub fn is_provisioned(&self) -> bool {
        self.adi_pb.is_some()
    }

    fn md_lu(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.keychain_identifier);
        hasher.finalize().into()
    }

    fn device_id(&self) -> String {
        Uuid::from_bytes(self.keychain_identifier).to_string()
    }
}
pub struct AnisetteClient {
    client_info: AnisetteClientInfo,
    url: String
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ProvisionBodyData {
    header: Dictionary,
    request: Dictionary,
}

#[derive(Debug)]
pub struct AnisetteData {
    machine_id: String,
    one_time_password: String,
    routing_info: String,
    device_description: String,
    device_user_agent: String,
    local_user_id: String,
    device_unique_identifier: String
}

impl AnisetteData {
    pub fn get_headers(&self, serial: String) -> HashMap<String, String> {
        let dt: DateTime<Utc> = Utc::now().round_subsecs(0);
        
        HashMap::from_iter([
            ("X-Apple-I-Client-Time".to_string(), dt.format("%+").to_string().replace("+00:00", "Z")),
            ("X-Apple-I-SRL-NO".to_string(), serial),
            ("X-Apple-I-TimeZone".to_string(), "UTC".to_string()),
            ("X-Apple-Locale".to_string(), "en_US".to_string()),
            ("X-Apple-I-MD-RINFO".to_string(), self.routing_info.clone()),
            ("X-Apple-I-MD-LU".to_string(), self.local_user_id.clone()),
            ("X-Mme-Device-Id".to_string(), self.device_unique_identifier.clone()),
            ("X-Apple-I-MD".to_string(), self.one_time_password.clone()),
            ("X-Apple-I-MD-M".to_string(), self.machine_id.clone()),
            ("X-Mme-Client-Info".to_string(), self.device_description.clone()),
            // [Shard] 서버의 user_agent를 비표준 키로 함께 실어 보낸다(client.rs가 GSA 요청 UA를 ADI
            // 기기와 맞추게). icloud_auth generate_headers가 cpd로 새지 않게 이 키를 벗겨낸다.
            ("X-Shard-User-Agent".to_string(), self.device_user_agent.clone()),
        ].into_iter())
    }
}

fn make_reqwest() -> Result<Client, AnisetteError> {
    Ok(ClientBuilder::new()
        .http1_title_case_headers()
        .danger_accept_invalid_certs(true) // TODO: pin the apple certificate
        .build()?)
}

impl AnisetteClient {
    pub async fn new(url: String) -> Result<AnisetteClient, AnisetteError> {
        let path = format!("{}/v3/client_info", url);
        let http_client = make_reqwest()?;
        let client_info = http_client.get(path)
            .send().await?
            .json::<AnisetteClientInfo>().await?;
        Ok(AnisetteClient {
            client_info,
            url
        })
    }

    fn build_apple_request(&self, state: &AnisetteState, builder: RequestBuilder) -> RequestBuilder {
        let dt: DateTime<Utc> = Utc::now().round_subsecs(0);

        builder.header("X-Mme-Client-Info", &self.client_info.client_info)
            .header("User-Agent", &self.client_info.user_agent)
            .header("Content-Type", "text/x-xml-plist")
            .header("X-Apple-I-MD-LU", encode_hex(&state.md_lu()))
            .header("X-Mme-Device-Id", state.device_id())
            .header("X-Apple-I-Client-Time", dt.format("%+").to_string())
            .header("X-Apple-I-TimeZone", "UTC")
            .header("X-Apple-Locale", "en_US")
    }

    pub async fn get_headers(&self, state: &AnisetteState) -> Result<AnisetteData, AnisetteError> {
        let path = format!("{}/v3/get_headers", self.url);
        let http_client = make_reqwest()?;

        #[derive(Serialize)]
        struct GetHeadersBody {
            identifier: String,
            adi_pb: String,
        }
        let body = GetHeadersBody {
            identifier: base64_encode(&state.keychain_identifier),
            adi_pb: base64_encode(state.adi_pb.as_ref().ok_or(AnisetteError::AnisetteNotProvisioned)?),
        };

        #[derive(Deserialize)]
        #[serde(tag = "result")]
        enum AnisetteHeaders {
            GetHeadersError {
                message: String
            },
            Headers {
                #[serde(rename = "X-Apple-I-MD-M")]
                machine_id: String,
                #[serde(rename = "X-Apple-I-MD")]
                one_time_password: String,
                #[serde(rename = "X-Apple-I-MD-RINFO")]
                routing_info: String,
            }
        }

        let headers = http_client.post(path)
            .json(&body)
            .send().await?
            .json::<AnisetteHeaders>().await?;
        match headers {
            AnisetteHeaders::GetHeadersError { message } => {
                // [Shard 2027-01-02] 예전엔 -45061(미프로비전)만 재프로비전하고 그 외엔 panic!이었다.
                // anisette 서버를 mac-ani(Mac-ADI)→genuine Windows-ADI로 바꾸면 폰의 옛 adi_pb가 새 서버와
                // 안 맞아 다른 코드의 에러가 오고 그게 패닉이 됐다(빌드447). **어떤 get_headers 에러든 재프로비전**
                // 으로 돌린다(패닉 금지) — 호출부가 1회 provision 후 재시도하므로 새 서버에 맞는 adi_pb를 새로 받는다.
                let _ = message;
                Err(AnisetteError::AnisetteNotProvisioned)
            },
            AnisetteHeaders::Headers { machine_id, one_time_password, routing_info } => {
                Ok(AnisetteData {
                    machine_id,
                    one_time_password,
                    routing_info,
                    device_description: self.client_info.client_info.clone(),
                    device_user_agent: self.client_info.user_agent.clone(),
                    local_user_id: encode_hex(&state.md_lu()),
                    device_unique_identifier: state.device_id()
                })
            }
        }
    }

    pub async fn provision(&self, state: &mut AnisetteState) -> Result<(), AnisetteError> {
        debug!("Provisioning Anisette");
        let http_client = make_reqwest()?;
        let resp = self.build_apple_request(&state, http_client.get("https://gsa.apple.com/grandslam/GsService2/lookup"))
            .send().await?;
        let text = resp.text().await?;

        let protocol_val = plist::Value::from_reader(Cursor::new(text.as_str()))?;
        // [Shard 2027-01-02] 애플 lookup이 예상 plist가 아니면(에러/HTML) 예전엔 unwrap 연쇄가 패닉났다 →
        // 응답을 담은 에러로 노출.
        let urls = protocol_val.as_dictionary().and_then(|d| d.get("urls")).and_then(|v| v.as_dictionary())
            .ok_or_else(|| AnisetteError::ProvisioningServerError(format!("lookup urls 없음: {}", text.chars().take(300).collect::<String>())))?;

        let start_provisioning_url = urls.get("midStartProvisioning").and_then(|v| v.as_string())
            .ok_or_else(|| AnisetteError::ProvisioningServerError("lookup: midStartProvisioning 없음".into()))?;
        let end_provisioning_url = urls.get("midFinishProvisioning").and_then(|v| v.as_string())
            .ok_or_else(|| AnisetteError::ProvisioningServerError("lookup: midFinishProvisioning 없음".into()))?;
        debug!("Got provisioning urls: {} and {}", start_provisioning_url, end_provisioning_url);

        // [Shard patch] http→ws 매핑도 한다 — 자체 호스팅 anisette-v3-server를 평문 http(예: :6969)로
        // 두면 기존 코드는 https→wss만 바꿔 "http://…"가 그대로 남아 connect_async가 실패했다.
        let provision_ws_url = format!("{}/v3/provisioning_session", self.url)
            .replace("https://", "wss://")
            .replace("http://", "ws://");
        let (mut connection, _) = connect_async(&provision_ws_url).await?;


        #[derive(Deserialize)]
        #[serde(tag = "result")]
        enum ProvisionInput {
            GiveIdentifier,
            GiveStartProvisioningData,
            GiveEndProvisioningData {
                #[allow(dead_code)] // it's not even dead, rust just has problems
                cpim: String
            },
            ProvisioningSuccess {
                #[allow(dead_code)] // it's not even dead, rust just has problems
                adi_pb: String
            },
            // [Shard patch] 서버가 실패를 이 result들로 보낸다 — enum에 없어서 예전엔 serde가 크래시해
            // 진짜 원인이 숨었다(사용자 폰엔 "unknown variant EndProvisioningError" 만 보였다). 이제 message를
            // 받아 그대로 에러로 올린다. Unknown(serde other)은 미래 변형까지 안전하게 잡는다.
            StartProvisioningError { message: Option<String> },
            EndProvisioningError { message: Option<String> },
            Timeout,
            #[serde(other)]
            Unknown,
        }

        loop {
            let Some(Ok(data)) = connection.next().await else {
                continue
            };
            if data.is_text() {
                let txt = data.to_text().unwrap();
                let msg: ProvisionInput = serde_json::from_str(txt)?;
                match msg {
                    ProvisionInput::GiveIdentifier => {
                        #[derive(Serialize)]
                        struct Identifier {
                            identifier: String // base64
                        }
                        let identifier = Identifier { identifier: base64_encode(&state.keychain_identifier) };
                        connection.send(Message::Text(serde_json::to_string(&identifier)?)).await?;
                    },
                    ProvisionInput::GiveStartProvisioningData => {
                        let http_client = make_reqwest()?;
                        let body_data = ProvisionBodyData { header: Dictionary::new(), request: Dictionary::new() };
                        let resp = self.build_apple_request(state, http_client.post(start_provisioning_url))
                            .body(plist_to_string(&body_data)?)
                            .send().await?;
                        let text = resp.text().await?;

                        let protocol_val = plist::Value::from_reader(Cursor::new(text.as_str()))?;
                        // [Shard 2027-01-02] spim 대신 에러 봉투(Status.ec/em)/HTML이면 패닉 대신 응답을 에러로.
                        let spim = protocol_val.as_dictionary()
                            .and_then(|d| d.get("Response")).and_then(|v| v.as_dictionary())
                            .and_then(|r| r.get("spim")).and_then(|v| v.as_string())
                            .ok_or_else(|| AnisetteError::ProvisioningServerError(
                                format!("startProvisioning: spim 없음 — {}", text.chars().take(400).collect::<String>())))?;

                        debug!("GiveStartProvisioningData");
                        #[derive(Serialize)]
                        struct Spim {
                            spim: String // base64
                        }
                        let spim = Spim { spim: spim.to_string() };
                        connection.send(Message::Text(serde_json::to_string(&spim)?)).await?;
                    },
                    ProvisionInput::GiveEndProvisioningData { cpim } => {
                        let http_client = make_reqwest()?;
                        let body_data = ProvisionBodyData { header: Dictionary::new(), request: Dictionary::from_iter([("cpim", cpim)].into_iter()) };
                        let resp = self.build_apple_request(state, http_client.post(end_provisioning_url))
                            .body(plist_to_string(&body_data)?)
                            .send().await?;
                        let text = resp.text().await?;

                        let protocol_val = plist::Value::from_reader(Cursor::new(text.as_str()))?;
                        // [Shard 2027-01-02] finish 응답이 에러 봉투(-29003 등)면 예전엔 unwrap이 패닉났다 →
                        // Response·ptm·tk가 없으면 응답을 담은 에러로 노출해 진짜 거부 코드가 보이게 한다.
                        let response = protocol_val.as_dictionary()
                            .and_then(|d| d.get("Response")).and_then(|v| v.as_dictionary())
                            .ok_or_else(|| AnisetteError::ProvisioningServerError(
                                format!("finishProvisioning: Response 파싱 실패 — {}", text.chars().take(400).collect::<String>())))?;

                        debug!("GiveEndProvisioningData");

                        #[derive(Serialize)]
                        struct EndProvisioning<'t> {
                            ptm: &'t str,
                            tk: &'t str,
                        }
                        let ptm = response.get("ptm").and_then(|v| v.as_string())
                            .ok_or_else(|| AnisetteError::ProvisioningServerError(
                                format!("finishProvisioning: ptm 없음 — {}", text.chars().take(400).collect::<String>())))?;
                        let tk = response.get("tk").and_then(|v| v.as_string())
                            .ok_or_else(|| AnisetteError::ProvisioningServerError(
                                format!("finishProvisioning: tk 없음 — {}", text.chars().take(400).collect::<String>())))?;
                        let end_provisioning = EndProvisioning { ptm, tk };
                        connection.send(Message::Text(serde_json::to_string(&end_provisioning)?)).await?;
                    },
                    ProvisionInput::ProvisioningSuccess { adi_pb } => {
                        debug!("ProvisioningSuccess");
                        state.adi_pb = Some(base64_decode(&adi_pb));
                        connection.close(None).await?;
                        break;
                    }
                    // [Shard patch] 서버 실패를 원문 메시지째 에러로 올린다(크래시 대신).
                    ProvisionInput::StartProvisioningError { message } => {
                        let _ = connection.close(None).await;
                        return Err(AnisetteError::ProvisioningServerError(
                            format!("StartProvisioning: {}", message.unwrap_or_else(|| "(no message)".into()))));
                    }
                    ProvisionInput::EndProvisioningError { message } => {
                        let _ = connection.close(None).await;
                        return Err(AnisetteError::ProvisioningServerError(
                            format!("EndProvisioning: {}", message.unwrap_or_else(|| "(no message)".into()))));
                    }
                    ProvisionInput::Timeout => {
                        let _ = connection.close(None).await;
                        return Err(AnisetteError::ProvisioningServerError("server timeout".into()));
                    }
                    ProvisionInput::Unknown => {
                        let _ = connection.close(None).await;
                        return Err(AnisetteError::ProvisioningServerError(
                            format!("unexpected server message: {txt}")));
                    }
                }
            } else if data.is_close() {
                break;
            }
        }

        Ok(())
    }
}


pub struct RemoteAnisetteProviderV3 {
    client_url: String,
    client: Option<AnisetteClient>,
    pub state: Option<AnisetteState>,
    configuration_path: PathBuf,
    serial: String
}

impl RemoteAnisetteProviderV3 {
    pub fn new(url: String, configuration_path: PathBuf, serial: String) -> RemoteAnisetteProviderV3 {
        RemoteAnisetteProviderV3 {
            client_url: url,
            client: None,
            state: None,
            configuration_path,
            serial
        }
    }
}

#[async_trait]
impl AnisetteHeadersProvider for RemoteAnisetteProviderV3 {
    async fn get_anisette_headers(
        &mut self,
        _skip_provisioning: bool,
    ) -> Result<HashMap<String, String>, AnisetteError> {
        if self.client.is_none() {
            self.client = Some(AnisetteClient::new(self.client_url.clone()).await?);
        }
        let client = self.client.as_ref().unwrap();

        fs::create_dir_all(&self.configuration_path)?;
        
        let config_path = self.configuration_path.join("state.plist");
        if self.state.is_none() {
            self.state = Some(if let Ok(text) = plist::from_file(&config_path) {
                text
            } else {
                AnisetteState::new()
            });
        }

        let state = self.state.as_mut().unwrap();
        if !state.is_provisioned() {
            client.provision(state).await?;
            plist::to_file_xml(&config_path, state)?;
        }
        let data = match client.get_headers(&state).await {
            Ok(data) => data,
            Err(err) => {
                if matches!(err, AnisetteError::AnisetteNotProvisioned) {
                    state.adi_pb = None;
                    client.provision(state).await?;
                    plist::to_file_xml(config_path, state)?;
                    client.get_headers(&state).await?
                } else { panic!() }
            },
        };
        Ok(data.get_headers(self.serial.clone()))
    }
}

#[cfg(test)]
mod tests {
    use crate::anisette_headers_provider::AnisetteHeadersProvider;
    use crate::remote_anisette_v3::RemoteAnisetteProviderV3;
    use crate::{AnisetteError, DEFAULT_ANISETTE_URL_V3};
    use log::info;

    #[tokio::test]
    async fn fetch_anisette_remote_v3() -> Result<(), AnisetteError> {
        crate::tests::init_logger();

        let mut provider = RemoteAnisetteProviderV3::new(DEFAULT_ANISETTE_URL_V3.to_string(), "anisette_test".into(), "0".to_string());
        info!(
            "Remote headers: {:?}",
            (&mut provider as &mut dyn AnisetteHeadersProvider).get_authentication_headers().await?
        );
        Ok(())
    }
}

