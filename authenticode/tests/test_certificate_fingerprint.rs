// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use authenticode::certificate_fingerprint;
use base16ct::HexDisplay;
use der::DecodePem;
use sha1::Sha1;
use sha2::Sha256;
use x509_cert::Certificate;

#[test]
fn test_certificate_fingerprint() {
    let certificate =
        Certificate::from_pem(include_bytes!("testdata/test_key_public.pem"))
            .unwrap();

    // Reference values from openssl x509 -in testdata/test_key_public.pem
    // -noout -fingerprint -sha1 (and -sha256).
    let sha1 = certificate_fingerprint::<Sha1>(&certificate).unwrap();
    assert_eq!(
        format!("{:x}", HexDisplay(&sha1)),
        "e0682727e3e153fb78a6f224ff0a0434e998e2a2"
    );

    let sha256 = certificate_fingerprint::<Sha256>(&certificate).unwrap();
    assert_eq!(
        format!("{:x}", HexDisplay(&sha256)),
        "5753cff3ffd5e745f32458c625576f100f666c7c43d9d152c1a493f198971538"
    );
}
