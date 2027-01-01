use crate::Error;
use omnisette::{AnisetteConfiguration, AnisetteHeaders};
use std::{collections::HashMap, time::SystemTime};

#[derive(Debug, Clone)]
pub struct AnisetteData {
    pub base_headers: HashMap<String, String>,
    pub generated_at: SystemTime,
    pub config: AnisetteConfiguration,
}

impl AnisetteData {
    /// Fetches the data at an anisette server
    pub async fn new(config: AnisetteConfiguration) -> Result<Self, crate::Error> {
        let mut b = AnisetteHeaders::get_anisette_headers_provider(config.clone())?;
        let base_headers = b.provider.get_authentication_headers().await?;

        Ok(AnisetteData { base_headers, generated_at: SystemTime::now(), config })
    }

    pub fn needs_refresh(&self) -> bool {
        let elapsed = self.generated_at.elapsed().unwrap();
        elapsed.as_secs() > 60
    }

    pub fn is_valid(&self) -> bool {
        let elapsed = self.generated_at.elapsed().unwrap();
        elapsed.as_secs() < 90
    }

    pub async fn refresh(&self) -> Result<Self, crate::Error> {
        Self::new(self.config.clone()).await
    }

    pub fn generate_headers(
        &self,
        cpd: bool,
        client_info: bool,
        app_info: bool,
    ) -> HashMap<String, String> {
        if !self.is_valid() {
            panic!("Invalid data!")
        }
        let mut headers = self.base_headers.clone();
        // [Shard] 서버 UA는 client.rs가 GSA 헤더에만 쓰는 비표준 키 — cpd/다른 어디에도 안 새게 벗긴다.
        headers.remove("X-Shard-User-Agent");
        // [Shard 2026-12-30] 원격 mac-ani 흐름(= SideStore iOS와 동일)에서 검증된 레시피: anisette 서버가 준
        // **실제 헤더(X-Apple-I-MD/MD-M/MD-RINFO/SRL-NO/Device-Id …)는 그대로 보내고**, client-info만
        // 최신 Mac 문자열로 override 한다(앱은 akd). 이전에 iPASide(= PC 로컬 AOSKit 흐름)의 "RINFO 제거 +
        // 가짜 시리얼"을 섞었다가 mac-ani의 실제 ADI와 어긋나 -20970이 났다 → 그 둘은 되돌리고 override만 남김.
        // client-info 값은 SideStore #1771(iOS 27.2.1·Sideloadly 설치, 동일 환경)이 실제 로그인에 성공한 값.
        headers.remove("X-Mme-Client-Info");
        if client_info {
            // [Shard 2027-01-01 M1] anisette 출처를 genuine **Windows ADI** 서버(anisette-server-rs --backend
            // windows)로 바꾼다 → client-info도 Windows로 일치시켜야 한다(provenance: Windows-ADI machine-id를
            // Mac이라 주장하면 -20970/-80045). 값은 서버의 /v3/client_info 기본값과 동일.
            headers.insert(
                "X-Mme-Client-Info".to_owned(),
                "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>".to_owned(),
            );
        }

        if app_info {
            headers.insert(
                "X-Apple-App-Info".to_owned(),
                "com.apple.gs.xcode.auth".to_owned(),
            );
            headers.insert("X-Xcode-Version".to_owned(), "27.0 (27A5218g)".to_owned());
        }

        if cpd {
            headers.insert("bootstrap".to_owned(), "true".to_owned());
            headers.insert("icscrec".to_owned(), "true".to_owned());
            headers.insert("loc".to_owned(), "en_US".to_owned());
            headers.insert("pbe".to_owned(), "false".to_owned());
            headers.insert("prkgen".to_owned(), "true".to_owned());
            headers.insert("svct".to_owned(), "iCloud".to_owned());
            // [Shard 2027-01-01 M2] Apple이 2026-12말부터 cpd에 Xcode 앱 식별(capp)이 없으면 -20970로
            // 거부(isideload cpd: capp="Xcode"). 로그인 요청이 "자기 앱이 Xcode"임을 선언해야 게이트 통과.
            headers.insert("capp".to_owned(), "Xcode".to_owned());
        }

        headers
    }

    pub fn to_plist(&self, cpd: bool, client_info: bool, app_info: bool) -> plist::Dictionary {
        let mut plist = plist::Dictionary::new();
        for (key, value) in self.generate_headers(cpd, client_info, app_info).iter() {
            plist.insert(key.to_owned(), plist::Value::String(value.to_owned()));
        }

        plist
    }

    pub fn get_header(&self, header: &str) -> Result<String, Error> {
        let headers = self
            .generate_headers(true, true, true)
            .iter()
            .map(|(k, v)| (k.to_lowercase(), v.to_lowercase()))
            .collect::<HashMap<String, String>>();

        match headers.get(&header.to_lowercase()) {
            Some(v) => Ok(v.to_string()),
            None => Err(Error::Parse),
        }
    }
}
