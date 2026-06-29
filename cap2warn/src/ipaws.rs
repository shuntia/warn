use nom::bytes::complete::take_until;

pub fn unpack_ipaws(ipaws_xml: &str) -> Option<Vec<&str>> {
    let (remaining, _) = take_until::<&str, &str, ()>("<alert")(ipaws_xml).ok()?;
    let (_, content) = take_until::<&str, &str, ()>("</ns1:alerts")(remaining).ok()?;
    Some(content.split_inclusive("</alert>").collect())
}
