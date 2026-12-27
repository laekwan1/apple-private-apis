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
        // [Shard 2026-12-27] iPASide 1.2.21 recipe for GSA -29004/-20970 on valid accounts (CHANGELOG
        // 2026-12-26, identical errors #28/#29): Apple now rejects the anisette's X-Apple-I-MD-RINFO
        // and a serial of "0", and demands a COHERENT modern Mac identity. Drop RINFO, pin a real
        // Mac serial, and set a modern Mac client-info below. (Earlier `Mac OS X;26.6` hit -20970 and
        // `iPhone OS;18.5` hit -29004 precisely because RINFO/serial/identity were not aligned.)
        headers.remove("X-Apple-I-MD-RINFO");
        headers.insert("X-Apple-I-SRL-NO".to_owned(), "C02000000000".to_owned());
        headers.remove("X-Mme-Client-Info");
        if client_info {
            // Coherent modern Mac identity (iPASide): model + Mac OS X 27.2.1 + akd app. The server's
            // (mac-ani) old OS is ignored — the ADI machine need not match the client-info device for
            // GSA to accept, once RINFO is dropped and the serial is a valid Mac serial.
            headers.insert(
                "X-Mme-Client-Info".to_owned(),
                "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>".to_owned(),
            );
        }

        if app_info {
            headers.insert(
                "X-Apple-App-Info".to_owned(),
                "com.apple.gs.xcode.auth".to_owned(),
            );
            headers.insert("X-Xcode-Version".to_owned(), "11.2 (11B41)".to_owned());
        }

        if cpd {
            headers.insert("bootstrap".to_owned(), "true".to_owned());
            headers.insert("icscrec".to_owned(), "true".to_owned());
            headers.insert("loc".to_owned(), "en_GB".to_owned());
            headers.insert("pbe".to_owned(), "false".to_owned());
            headers.insert("prkgen".to_owned(), "true".to_owned());
            headers.insert("svct".to_owned(), "iCloud".to_owned());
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
