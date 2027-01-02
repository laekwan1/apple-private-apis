use std::str::FromStr;

// use crate::anisette::AnisetteData;
use crate::{anisette::AnisetteData, Error};
use aes::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use omnisette::AnisetteConfiguration;
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue}, Certificate, Client, ClientBuilder, Proxy, Response
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srp::{
    client::{SrpClient, SrpClientVerifier},
    groups::G_2048,
};
use tokio::sync::Mutex;

const GSA_ENDPOINT: &str = "https://gsa.apple.com/grandslam/GsService2";
const APPLE_ROOT: &[u8] = include_bytes!("./apple_root.der");

#[derive(Debug, Serialize, Deserialize)]
pub struct InitRequestBody {
    #[serde(rename = "A2k")]
    a_pub: plist::Value,
    cpd: plist::Dictionary,
    #[serde(rename = "o")]
    operation: String,
    ps: Vec<String>,
    #[serde(rename = "u")]
    username: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RequestHeader {
    #[serde(rename = "Version")]
    version: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InitRequest {
    #[serde(rename = "Header")]
    header: RequestHeader,
    #[serde(rename = "Request")]
    request: InitRequestBody,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChallengeRequestBody {
    #[serde(rename = "M1")]
    m: plist::Value,
    cpd: plist::Dictionary,
    c: String,
    #[serde(rename = "o")]
    operation: String,
    #[serde(rename = "u")]
    username: String,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ChallengeRequest {
    #[serde(rename = "Header")]
    header: RequestHeader,
    #[serde(rename = "Request")]
    request: ChallengeRequestBody,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthTokenRequestBody {
    app: Vec<String>,
    c: plist::Value,
    cpd: plist::Dictionary,
    #[serde(rename = "o")]
    operation: String,
    t: String,
    u: String,
    checksum: plist::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthTokenRequest {
    #[serde(rename = "Header")]
    header: RequestHeader,
    #[serde(rename = "Request")]
    request: AuthTokenRequestBody,
}

pub struct AppleAccount {
    //TODO: move this to omnisette
    pub anisette: Mutex<AnisetteData>,
    // pub spd:  Option<plist::Dictionary>,
    //mutable spd
    pub spd: Option<plist::Dictionary>,
    client: Client,
}

#[derive(Clone)]
pub struct AppToken {
    pub app_tokens: plist::Dictionary,
    pub auth_token: String,
    pub app: String,
}
//Just make it return a custom enum, with LoggedIn(account: AppleAccount) or Needs2FA(FinishLoginDel: fn(i32) -> TFAResponse)
#[repr(C)]
#[derive(Debug)]
pub enum LoginState {
    LoggedIn,
    // NeedsSMS2FASent(Send2FAToDevices),
    NeedsDevice2FA,
    Needs2FAVerification,
    NeedsSMS2FA,
    NeedsSMS2FAVerification(VerifyBody),
    NeedsExtraStep(String),
    NeedsLogin,
}

#[derive(Serialize, Debug, Clone)]
struct VerifyCode {
    code: String,
}

#[derive(Serialize, Debug, Clone)]
struct PhoneNumber {
    id: u32
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VerifyBody {
    phone_number: PhoneNumber,
    mode: String,
    security_code: Option<VerifyCode>
}

#[repr(C)]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedPhoneNumber {
    pub number_with_dial_code: String,
    pub last_two_digits: String,
    pub push_mode: String,
    pub id: u32
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationExtras {
    pub trusted_phone_numbers: Vec<TrustedPhoneNumber>,
    pub recovery_url: Option<String>,
    pub cant_use_phone_number_url: Option<String>,
    pub dont_have_access_url: Option<String>,
    pub recovery_web_url: Option<String>,
    pub repair_phone_number_url: Option<String>,
    pub repair_phone_number_web_url: Option<String>,
    #[serde(skip)]
    pub new_state: Option<LoginState>,
}

// impl Send2FAToDevices {
//     pub fn send_2fa_to_devices(&self) -> LoginResponse {
//         self.account.send_2fa_to_devices().unwrap()
//     }
// }

// impl Verify2FA {
//     pub fn verify_2fa(&self, tfa_code: &str) -> LoginResponse {
//         self.account.verify_2fa(&tfa_code).unwrap()
//     }
// }

async fn parse_response(res: Result<Response, reqwest::Error>) -> Result<plist::Dictionary, crate::Error> {
    let res = res?.text().await?;
    let res: plist::Dictionary = match plist::from_bytes(res.as_bytes()) {
        Ok(d) => d,
        // [Shard patch] plist가 아니면(애플이 HTML/에러페이지 반환) 본문 앞부분(공백 접어서 600자)을
        // 에러에 담아 폰 로그로 실제 원인을 노출한다.
        Err(_) => {
            let snippet: String = res.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(600).collect();
            return Err(crate::Error::ServerNonPlist(snippet));
        }
    };
    let res: plist::Value = res.get("Response").unwrap().to_owned();
    match res {
        plist::Value::Dictionary(dict) => Ok(dict),
        _ => Err(crate::Error::Parse),
    }
}

impl AppleAccount {
    pub async fn new(config: AnisetteConfiguration) -> Result<Self, crate::Error> {
        let anisette = AnisetteData::new(config).await?;
        Ok(Self::new_with_anisette(anisette)?)
    }

    pub fn new_with_anisette(anisette: AnisetteData) -> Result<Self, crate::Error> {
        let client = ClientBuilder::new()
            .add_root_certificate(Certificate::from_der(APPLE_ROOT)?)
            .http1_title_case_headers()
            // Disable connection pooling (fresh connection per request). iloader v2.3.3
            // "disabled reqwest connection pooling to reduce HTTP 429 errors from GrandSlam"
            // — Apple's edge rate-limits reused connections harder. Login is a rare request,
            // so there is no pooling benefit, and dodging the 429 is what matters.
            .pool_max_idle_per_host(0)
            .connection_verbose(true)
            .build()?;

        Ok(AppleAccount {
            client,
            anisette: Mutex::new(anisette),
            spd: None,
        })
    }

    pub async fn login(
        appleid_closure: impl Fn() -> (String, String),
        tfa_closure: impl Fn() -> String,
        config: AnisetteConfiguration,
    ) -> Result<AppleAccount, Error> {
        let anisette = AnisetteData::new(config).await?;
        AppleAccount::login_with_anisette(appleid_closure, tfa_closure, anisette).await
    }

    pub async fn get_anisette(&self) -> AnisetteData {
        let mut locked = self.anisette.lock().await;
        if locked.needs_refresh() {
            *locked = locked.refresh().await.unwrap();
        }
        locked.clone()
    }

    pub async fn get_app_token(&self, app_name: &str) -> Result<AppToken, Error> {
        let spd = self.spd.as_ref().unwrap();
        // println!("spd: {:#?}", spd);
        let dsid = spd.get("adsid").unwrap().as_string().unwrap();
        let auth_token = spd.get("GsIdmsToken").unwrap().as_string().unwrap();

        let valid_anisette = self.get_anisette().await;

        let sk = spd.get("sk").unwrap().as_data().unwrap();
        let c = spd.get("c").unwrap().as_data().unwrap();
        println!("adsid: {}", dsid);
        println!("GsIdmsToken: {}", auth_token);
        // println!("spd: {:#?}", spd);
        println!("sk: {:#?}", sk);
        println!("c: {:#?}", c);

        let checksum = Self::create_checksum(&sk.to_vec(), dsid, app_name);

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );
        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.insert(
            "User-Agent",
            HeaderValue::from_str(
                // [Shard] GSA 요청 UA도 anisette 서버가 준 user_agent로 맞춘다(ADI 기기의 OS와 일치).
                // 하드코딩 CFNetwork/1404 Darwin/22(macOS13)는 mac-ani(10.12.6=Darwin16)와 어긋났다.
                valid_anisette.base_headers.get("X-Shard-User-Agent")
                    .map(|s| s.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("akd/1.0 CFNetwork/808.1.4"),
            ).unwrap(),
        );
        // [Shard] GSA 요청의 client-info를 anisette 서버가 준 실제 기기·OS로 맞춘다(앱 구간만 akd).
        // 하드코딩(<MacBookPro13,2> macOS;13.1)은 실제 Mac-ADI 서버(mac-ani: <MacBookPro13,3> Mac OS X;10.12.6)와
        // 어긋나 애플이 로그인을 거부했다(헤더 ↔ ADI 불일치). generate_headers가 서버값+akd로 만든다.
        let shard_ci = valid_anisette
            .generate_headers(false, true, false)
            .remove("X-Mme-Client-Info")
            .unwrap_or_else(|| "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>".to_string());
        gsa_headers.insert(
            "X-MMe-Client-Info",
            HeaderValue::from_str(&shard_ci).unwrap(),
        );
        // [Shard 2027-01-01 M2] 모든 GsService2 요청에 **Xcode 앱 신원 헤더**. 2026-12말부터 이게 없으면
        // 게이트(-29004 client-info)는 통과해도 다음 단계가 -20970("자기 앱을 대라")로 거부된다
        // (isideload grandslam.rs base_headers·iauth PR#1). X-MMe-Client-Info에 Xcode 토큰을 넣는 건 503
        // 함정이라 금지지만, 아래 별도 헤더들은 반드시 보내야 한다.
        for (k, v) in [
            ("X-Apple-Client-App-Name", "Xcode"),
            ("X-Apple-I-Client-Bundle-Id", "com.apple.dt.Xcode"),
            ("X-Apple-App-Info", "com.apple.gs.xcode.auth"),
            ("X-Xcode-Version", "27.0 (27A5218g)"),
            ("X-Apple-I-SRL-NO", "C02000000000"),
        ] {
            gsa_headers.insert(
                HeaderName::from_str(k).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }

        let header = RequestHeader {
            version: "1.0.1".to_string(),
        };
        let body = AuthTokenRequestBody {
            cpd: valid_anisette.to_plist(true, false, false),
            app: vec![app_name.to_string()],
            c: plist::Value::Data(c.to_vec()),
            operation: "apptokens".to_owned(),
            t: auth_token.to_string(),
            u: dsid.to_string(),
            checksum: plist::Value::Data(checksum),
        };

        let packet = AuthTokenRequest {
            header: header.clone(),
            request: body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        println!("{:?}", gsa_headers.clone());
        println!("{:?}", buffer);

        let res = self
            .client
            .post(GSA_ENDPOINT)
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await;
        let res = parse_response(res).await?;
        let err_check = Self::check_error(&res);
        if err_check.is_err() {
            return Err(err_check.err().unwrap());
        }
        println!("{:?}", res);
        todo!()
    }

    fn create_checksum(session_key: &Vec<u8>, dsid: &str, app_name: &str) -> Vec<u8> {
        Hmac::<Sha256>::new_from_slice(&session_key)
            .unwrap()
            .chain_update("apptokens".as_bytes())
            .chain_update(dsid.as_bytes())
            .chain_update(app_name.as_bytes())
            .finalize()
            .into_bytes()
            .to_vec()
    }

    /// # Arguments
    ///
    /// * `appleid_closure` - A closure that takes no arguments and returns a tuple of the Apple ID and password
    /// * `tfa_closure` - A closure that takes no arguments and returns the 2FA code
    /// * `anisette` - AnisetteData
    /// # Examples
    ///
    /// ```
    /// use icloud_auth::AppleAccount;
    /// use omnisette::AnisetteData;
    ///
    /// let anisette = AnisetteData::new();
    /// let account = AppleAccount::login(
    ///   || ("test@waffle.me", "password")
    ///   || "123123",
    ///  anisette
    /// );
    /// ```
    /// Note: You would not provide the 2FA code like this, you would have to actually ask input for it.
    //TODO: add login_with_anisette and login, where login autodetcts anisette
    pub async fn login_with_anisette<F: Fn() -> (String, String), G: Fn() -> String>(
        appleid_closure: F,
        tfa_closure: G,
        anisette: AnisetteData,
    ) -> Result<AppleAccount, Error> {
        let mut _self = AppleAccount::new_with_anisette(anisette)?;
        let (username, password) = appleid_closure();
        let mut response = _self.login_email_pass(&username, &password).await?;
        loop {
            match response {
                LoginState::NeedsDevice2FA => response = _self.send_2fa_to_devices().await?,
                LoginState::Needs2FAVerification => {
                    response = _self.verify_2fa(tfa_closure()).await?
                }
                LoginState::NeedsSMS2FA => {
                    response = _self.send_sms_2fa_to_devices(1).await?
                }
                LoginState::NeedsSMS2FAVerification(body) => {
                    response = _self.verify_sms_2fa(tfa_closure(), body).await?
                }
                LoginState::NeedsLogin => {
                    response = _self.login_email_pass(&username, &password).await?
                }
                LoginState::LoggedIn => return Ok(_self),
                LoginState::NeedsExtraStep(step) => {
                    if _self.get_pet().is_some() {
                        return Ok(_self)
                    } else {
                        return Err(Error::ExtraStep(step))
                    }
                }
            }
        }
    }

    pub fn get_pet(&self) -> Option<String> {
        let Some(token) = self.spd.as_ref().unwrap().get("t") else {
            return None
        };
        Some(token.as_dictionary().unwrap().get("com.apple.gs.idms.pet")
            .unwrap().as_dictionary().unwrap().get("token").unwrap().as_string().unwrap().to_string())
    }

    pub fn get_name(&self) -> (String, String) {
        (
            self.spd.as_ref().unwrap().get("fn").unwrap().as_string().unwrap().to_string(),
            self.spd.as_ref().unwrap().get("ln").unwrap().as_string().unwrap().to_string()
        )
    }

    pub async fn login_email_pass(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<LoginState, Error> {
        let srp_client = SrpClient::<Sha256>::new(&G_2048);
        let a: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
        let a_pub = srp_client.compute_public_ephemeral(&a);

        let valid_anisette = self.get_anisette().await;

        let mut gsa_headers = HeaderMap::new();
        gsa_headers.insert(
            "Content-Type",
            HeaderValue::from_str("text/x-xml-plist").unwrap(),
        );
        gsa_headers.insert("Accept", HeaderValue::from_str("*/*").unwrap());
        gsa_headers.insert(
            "User-Agent",
            HeaderValue::from_str(
                // [Shard] GSA 요청 UA도 anisette 서버가 준 user_agent로 맞춘다(ADI 기기의 OS와 일치).
                // 하드코딩 CFNetwork/1404 Darwin/22(macOS13)는 mac-ani(10.12.6=Darwin16)와 어긋났다.
                valid_anisette.base_headers.get("X-Shard-User-Agent")
                    .map(|s| s.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("akd/1.0 CFNetwork/808.1.4"),
            ).unwrap(),
        );
        // [Shard] GSA 요청의 client-info를 anisette 서버가 준 실제 기기·OS로 맞춘다(앱 구간만 akd).
        // 하드코딩(<MacBookPro13,2> macOS;13.1)은 실제 Mac-ADI 서버(mac-ani: <MacBookPro13,3> Mac OS X;10.12.6)와
        // 어긋나 애플이 로그인을 거부했다(헤더 ↔ ADI 불일치). generate_headers가 서버값+akd로 만든다.
        let shard_ci = valid_anisette
            .generate_headers(false, true, false)
            .remove("X-Mme-Client-Info")
            .unwrap_or_else(|| "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>".to_string());
        gsa_headers.insert(
            "X-MMe-Client-Info",
            HeaderValue::from_str(&shard_ci).unwrap(),
        );
        // [Shard 2027-01-01 M2] 모든 GsService2 요청에 **Xcode 앱 신원 헤더**. 2026-12말부터 이게 없으면
        // 게이트(-29004 client-info)는 통과해도 다음 단계가 -20970("자기 앱을 대라")로 거부된다
        // (isideload grandslam.rs base_headers·iauth PR#1). X-MMe-Client-Info에 Xcode 토큰을 넣는 건 503
        // 함정이라 금지지만, 아래 별도 헤더들은 반드시 보내야 한다.
        for (k, v) in [
            ("X-Apple-Client-App-Name", "Xcode"),
            ("X-Apple-I-Client-Bundle-Id", "com.apple.dt.Xcode"),
            ("X-Apple-App-Info", "com.apple.gs.xcode.auth"),
            ("X-Xcode-Version", "27.0 (27A5218g)"),
            ("X-Apple-I-SRL-NO", "C02000000000"),
        ] {
            gsa_headers.insert(
                HeaderName::from_str(k).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }

        let header = RequestHeader {
            version: "1.0.1".to_string(),
        };
        let body = InitRequestBody {
            a_pub: plist::Value::Data(a_pub),
            cpd: valid_anisette.to_plist(true, false, false),
            operation: "init".to_string(),
            ps: vec!["s2k".to_string(), "s2k_fo".to_string()],
            username: username.to_string(),
        };

        let packet = InitRequest {
            header: header.clone(),
            request: body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        // println!("{:?}", gsa_headers.clone());
        // println!("{:?}", buffer);

        let res = self
            .client
            .post(GSA_ENDPOINT)
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await;

        let res = parse_response(res).await?;
        let err_check = Self::check_error(&res);
        if err_check.is_err() {
            return Err(err_check.err().unwrap());
        }
        // println!("{:?}", res);
        let salt = res.get("s").unwrap().as_data().unwrap();
        let b_pub = res.get("B").unwrap().as_data().unwrap();
        let iters = res.get("i").unwrap().as_signed_integer().unwrap();
        let c = res.get("c").unwrap().as_string().unwrap();

        let mut password_hasher = sha2::Sha256::new();
        password_hasher.update(&password.as_bytes());
        let hashed_password = password_hasher.finalize();

        let mut password_buf = [0u8; 32];
        pbkdf2::pbkdf2::<hmac::Hmac<Sha256>>(
            &hashed_password,
            salt,
            iters as u32,
            &mut password_buf,
        );

        let verifier: SrpClientVerifier<Sha256> = srp_client
            .process_reply(&a, &username.as_bytes(), &password_buf, salt, b_pub)
            .unwrap();

        let m = verifier.proof();

        let body = ChallengeRequestBody {
            m: plist::Value::Data(m.to_vec()),
            c: c.to_string(),
            cpd: valid_anisette.to_plist(true, false, false),
            operation: "complete".to_string(),
            username: username.to_string(),
        };

        let packet = ChallengeRequest {
            header,
            request: body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &packet)?;
        let buffer = String::from_utf8(buffer).unwrap();

        let res = self
            .client
            .post(GSA_ENDPOINT)
            .headers(gsa_headers.clone())
            .body(buffer)
            .send().await;

        let res = parse_response(res).await?;
        let err_check = Self::check_error(&res);
        if err_check.is_err() {
            return Err(err_check.err().unwrap());
        }
        // println!("{:?}", res);
        let m2 = res.get("M2").unwrap().as_data().unwrap();
        verifier.verify_server(&m2).unwrap();

        let spd = res.get("spd").unwrap().as_data().unwrap();
        let decrypted_spd = Self::decrypt_cbc(&verifier, spd);
        let decoded_spd: plist::Dictionary = plist::from_bytes(&decrypted_spd).unwrap();

        let status = res.get("Status").unwrap().as_dictionary().unwrap();

        self.spd = Some(decoded_spd);

        if let Some(plist::Value::String(s)) = status.get("au") {
            return match s.as_str() {
                "trustedDeviceSecondaryAuth" => Ok(LoginState::NeedsDevice2FA),
                "secondaryAuth" => Ok(LoginState::NeedsSMS2FA),
                _unk => Ok(LoginState::NeedsExtraStep(_unk.to_string()))
            }
        }

        // [Shard 2027-01-01 M2] au가 없으면 hsc로 2FA를 판정한다. 409 = 코드가 이미 기기로 발송됨
        // (요청 단계를 건너뛰고 곧바로 검증으로) — isideload의 "validateCode without au" 경로. 이게 없으면
        // 애플이 코드를 보냈는데도 LoggedIn으로 오판해 검증창이 안 뜨고 로그인이 미완으로 끝난다.
        if let Some(hsc) = status.get("hsc").and_then(|v| v.as_signed_integer()) {
            if hsc == 409 {
                return Ok(LoginState::Needs2FAVerification);
            }
        }

        Ok(LoginState::LoggedIn)
    }

    fn create_session_key(usr: &SrpClientVerifier<Sha256>, name: &str) -> Vec<u8> {
        Hmac::<Sha256>::new_from_slice(&usr.key())
            .unwrap()
            .chain_update(name.as_bytes())
            .finalize()
            .into_bytes()
            .to_vec()
    }

    fn decrypt_cbc(usr: &SrpClientVerifier<Sha256>, data: &[u8]) -> Vec<u8> {
        let extra_data_key = Self::create_session_key(usr, "extra data key:");
        let extra_data_iv = Self::create_session_key(usr, "extra data iv:");
        let extra_data_iv = &extra_data_iv[..16];

        cbc::Decryptor::<aes::Aes256>::new_from_slices(&extra_data_key, extra_data_iv)
            .unwrap()
            .decrypt_padded_vec_mut::<Pkcs7>(&data)
            .unwrap()
    }

    pub async fn send_2fa_to_devices(&self) -> Result<LoginState, crate::Error> {
        let headers = self.build_2fa_headers(false);

        let res = self
            .client
            .get("https://gsa.apple.com/auth/verify/trusteddevice")
            .headers(headers.await)
            .send().await?;

        // 재전송 엔드포인트가 405 등으로 막혀도, 디바이스 2FA 코드는 로그인 시점에 애플이
        // 이미 트러스티드 기기로 자동 전송한다. 상태와 무관하게 검증 단계로 진행한다.
        let _ = res;
        return Ok(LoginState::Needs2FAVerification);
    }

    pub async fn send_sms_2fa_to_devices(&self, phone_id: u32) -> Result<LoginState, crate::Error> {
        let headers = self.build_2fa_headers(true);


        let body = VerifyBody {
            phone_number: PhoneNumber {
                id: phone_id
            },
            mode: "sms".to_string(),
            security_code: None
        };

        let res = self
            .client
            .put("https://gsa.apple.com/auth/verify/phone")
            .headers(headers.await)
            .json(&body)
            .send().await?;

        // 끝 슬래시(/auth/verify/phone/)가 405의 원인으로 보여 제거. 실패하면 상태+본문을 드러낸다.
        if !res.status().is_success() {
            let __s = res.status().as_u16() as i64;
            let __b = res.text().await.unwrap_or_default();
            return Err(Error::AuthSrpWithMessage(__s, __b));
        }

        return Ok(LoginState::NeedsSMS2FAVerification(body));
    }

    pub async fn get_auth_extras(&self) -> Result<AuthenticationExtras, Error> {
        let headers = self.build_2fa_headers(true);

        let req = self.client
            .get("https://gsa.apple.com/auth")
            .headers(headers.await)
            .header("Accept", "application/json")
            .send().await?;
        let status = req.status().as_u16();
        let mut new_state = req.json::<AuthenticationExtras>().await?;
        if status == 201 {
            new_state.new_state = Some(LoginState::NeedsSMS2FAVerification(VerifyBody {
                phone_number: PhoneNumber {
                    id: new_state.trusted_phone_numbers.first().unwrap().id
                },
                mode: "sms".to_string(),
                security_code: None
            }));
        }

        Ok(new_state)
    }

    pub async fn verify_2fa(&self, code: String) -> Result<LoginState, Error> {
        let headers = self.build_2fa_headers(false);
        // println!("Recieved code: {}", code);
        let res = self
            .client
            .get("https://gsa.apple.com/grandslam/GsService2/validate")
            .headers(headers.await)
            .header(
                HeaderName::from_str("security-code").unwrap(),
                HeaderValue::from_str(&code).unwrap(),
            )
            .send().await?;

        let res: plist::Dictionary =
            plist::from_bytes(res.text().await?.as_bytes())?;

        Self::check_error(&res)?;

        Ok(LoginState::NeedsLogin)
    }

    pub async fn verify_sms_2fa(&self, code: String, mut body: VerifyBody) -> Result<LoginState, Error> {
        let headers = self.build_2fa_headers(true).await;
        // println!("Recieved code: {}", code);

        body.security_code = Some(VerifyCode { code });

        let res = self
            .client
            .post("https://gsa.apple.com/auth/verify/phone/securitycode")
            .headers(headers)
            .header("accept", "application/json")
            .json(&body)
            .send().await?;

        if res.status() != 200 {
            return Err(Error::Bad2faCode);
        }

        Ok(LoginState::NeedsLogin)
    }

    fn check_error(res: &plist::Dictionary) -> Result<(), Error> {
        let res = match res.get("Status") {
            Some(plist::Value::Dictionary(d)) => d,
            _ => &res,
        };

        let ec = res.get("ec").and_then(|v| v.as_signed_integer()).unwrap_or(0);
        if ec != 0 {
            let em = res.get("em").and_then(|v| v.as_string()).unwrap_or("").to_owned();
            // [Shard 2027-01-02] -20970의 em은 너무 일반적이라 원인이 안 보였다. Status의 진단 필드를
            // 에러에 실어 resign-log로 노출한다 — 특히 au(2FA 종류: trustedDeviceSecondaryAuth/secondaryAuth가
            // 딸려오면 에러가 아니라 2FA 신호인데 오판 중일 수 있다)·hsc·나머지 키 목록.
            let au = res.get("au").and_then(|v| v.as_string()).unwrap_or("-");
            let hsc = res.get("hsc").and_then(|v| v.as_signed_integer());
            let keys: Vec<&str> = res.keys().map(|k| k.as_str()).collect();
            let msg = format!("{em} [au={au} hsc={hsc:?} keys={}]", keys.join(","));
            return Err(Error::AuthSrpWithMessage(ec, msg));
        }

        Ok(())
    }

    pub async fn build_2fa_headers(&self, sms: bool) -> HeaderMap {
        let spd = self.spd.as_ref().unwrap();
        let dsid = spd.get("adsid").unwrap().as_string().unwrap();
        let token = spd.get("GsIdmsToken").unwrap().as_string().unwrap();

        let identity_token = base64::encode(format!("{}:{}", dsid, token));

        let valid_anisette = self.get_anisette().await;

        let mut headers = HeaderMap::new();
        valid_anisette
            .generate_headers(false, true, true)
            .iter()
            .for_each(|(k, v)| {
                headers.append(
                    HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            });

        if !sms {
            headers.insert(
                "Content-Type",
                HeaderValue::from_str("text/x-xml-plist").unwrap(),
            );
            headers.insert("Accept", HeaderValue::from_str("text/x-xml-plist").unwrap());
        }
        // [Shard 2027-01-01 M2] UA를 "Xcode"로 두면 2FA 엔드포인트에서도 503 함정(Dadoum #59) — akd UA로.
        // 2FA 요청에도 로그인과 같은 Xcode 앱 신원 헤더를 붙인다(isideload build_2fa_headers와 정합).
        headers.insert(
            "User-Agent",
            HeaderValue::from_str("akd/1.0 CFNetwork/808.1.4").unwrap(),
        );
        headers.insert("Accept-Language", HeaderValue::from_str("en-us").unwrap());
        for (k, v) in [
            ("X-Apple-Client-App-Name", "Xcode"),
            ("X-Apple-I-Client-Bundle-Id", "com.apple.dt.Xcode"),
            ("X-Apple-App-Info", "com.apple.gs.xcode.auth"),
            ("X-Xcode-Version", "27.0 (27A5218g)"),
            ("X-Apple-I-SRL-NO", "C02000000000"),
        ] {
            headers.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        headers.append(
            "X-Apple-Identity-Token",
            HeaderValue::from_str(&identity_token).unwrap(),
        );

        headers.insert(
            "Loc",
            HeaderValue::from_str(&valid_anisette.get_header("x-apple-locale").unwrap()).unwrap(),
        );

        headers
    }
}
