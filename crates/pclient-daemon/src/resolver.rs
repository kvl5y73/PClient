use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, ensure};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use pclient_core::dns::DnsOverTls;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_QUERY: usize = 4096;
const TCP_TIMEOUT: Duration = Duration::from_secs(15);

/// Transparent UDP/TCP port 53 service. It has no socket or resolver fallback of its own.
pub struct Resolver(pub DnsOverTls);

impl Resolver {
    pub async fn probe(&self) -> anyhow::Result<()> {
        let mut query = Message::new();
        query
            .set_id(rand::random())
            .set_recursion_desired(true)
            .add_query(Query::query(Name::root(), RecordType::NS));
        let wire = query.to_vec()?;
        let answer = self.resolve(&query, &wire).await?;
        ensure!(
            answer.response_code() == ResponseCode::NoError,
            "DNS upstream is not answering"
        );
        Ok(())
    }

    pub async fn udp(&self, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        let query = parse_query(wire)?;
        let answer = self.answer(&query, wire).await?;
        let limit = usize::from(query.max_payload().clamp(512, 1232));
        if answer.len() > limit {
            let mut response = response_for(&query, Message::from_vec(&answer)?.response_code());
            response.set_truncated(true);
            return Ok(response.to_vec()?);
        }
        Ok(answer)
    }

    pub async fn tcp<S>(&self, mut stream: S) -> anyhow::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        loop {
            let length = match tokio::time::timeout(TCP_TIMEOUT, stream.read_u16()).await? {
                Ok(length) => usize::from(length),
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            ensure!(
                (12..=MAX_QUERY).contains(&length),
                "invalid DNS message size"
            );
            let mut wire = vec![0; length];
            tokio::time::timeout(TCP_TIMEOUT, stream.read_exact(&mut wire)).await??;
            let query = parse_query(&wire)?;
            let answer = self.answer(&query, &wire).await?;
            tokio::time::timeout(TCP_TIMEOUT, async {
                stream.write_u16(u16::try_from(answer.len())?).await?;
                stream.write_all(&answer).await?;
                stream.flush().await?;
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
    }

    async fn answer(&self, query: &Message, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        match self.resolve_wire(query, wire).await {
            Ok(answer) => Ok(answer),
            Err(_) => Ok(response_for(query, ResponseCode::ServFail).to_vec()?),
        }
    }

    async fn resolve(&self, query: &Message, wire: &[u8]) -> anyhow::Result<Message> {
        Ok(Message::from_vec(&self.resolve_wire(query, wire).await?)?)
    }

    async fn resolve_wire(&self, query: &Message, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        let answer = self.0.query(wire).await?;
        let parsed = Message::from_vec(&answer).context("invalid upstream DNS message")?;
        ensure!(
            parsed.message_type() == MessageType::Response
                && parsed.op_code() == OpCode::Query
                && parsed.queries() == query.queries(),
            "DNS response does not match the query"
        );
        Ok(answer)
    }
}

fn parse_query(wire: &[u8]) -> anyhow::Result<Message> {
    ensure!(
        (12..=MAX_QUERY).contains(&wire.len()),
        "invalid DNS message size"
    );
    let query = Message::from_vec(wire)?;
    ensure!(
        query.message_type() == MessageType::Query
            && query.op_code() == OpCode::Query
            && query.queries().len() == 1,
        "expected a single DNS question"
    );
    Ok(query)
}

fn response_for(query: &Message, code: ResponseCode) -> Message {
    let mut response = Message::new();
    response
        .set_id(query.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(query.recursion_desired())
        .set_recursion_available(true)
        .set_response_code(code)
        .add_queries(query.queries().iter().cloned());
    response
}

pub type SharedResolver = Arc<Resolver>;
