//! Wire-compatible subset of EasyTier's common.proto.
#[cfg(feature = "transport")]
pub mod common {
    #[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
    pub struct Url {
        #[prost(string, tag = "1")]
        pub url: String,
    }

    #[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
    pub struct TunnelInfo {
        #[prost(string, tag = "1")]
        pub tunnel_type: String,
        #[prost(message, optional, tag = "2")]
        pub local_addr: Option<Url>,
        #[prost(message, optional, tag = "3")]
        pub remote_addr: Option<Url>,
        #[prost(message, optional, tag = "4")]
        pub resolved_remote_addr: Option<Url>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum CompressionAlgoPb {
        Invalid = 0,
        None = 1,
        Zstd = 2,
        Lzo = 3,
    }

    impl CompressionAlgoPb {
        pub const fn as_str_name(&self) -> &'static str {
            match self {
                Self::Invalid => "Invalid",
                Self::None => "None",
                Self::Zstd => "Zstd",
                Self::Lzo => "Lzo",
            }
        }

        pub fn from_str_name(value: &str) -> Option<Self> {
            [Self::Invalid, Self::None, Self::Zstd, Self::Lzo]
                .into_iter()
                .find(|algo| algo.as_str_name() == value)
        }
    }

    #[test]
    fn common_proto_wire_tags() {
        use prost::Message;
        let url = |value: &str| Some(Url { url: value.into() });
        let info = TunnelInfo {
            tunnel_type: "udp".into(),
            local_addr: url("a"),
            remote_addr: url("b"),
            resolved_remote_addr: url("c"),
        };
        let bytes = b"\x0a\x03udp\x12\x03\x0a\x01a\x1a\x03\x0a\x01b\x22\x03\x0a\x01c";
        assert_eq!(info.encode_to_vec(), bytes);
        assert_eq!(TunnelInfo::decode(bytes.as_slice()).unwrap(), info);
        for (value, name) in ["Invalid", "None", "Zstd", "Lzo"].into_iter().enumerate() {
            assert_eq!(
                CompressionAlgoPb::from_str_name(name).unwrap() as usize,
                value
            );
        }
    }
}
