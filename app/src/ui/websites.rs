//! Websites with a route of their own: what the window and the command line do with them. Their rules are
//! [`crate::sites`].

use super::Ui;
use crate::model::{BLOCK, Profile, Setup};
use crate::sites::{self, Answered};

/// The website in `raw`, a typed address or a pasted link, as `s` holds or can take it; else why it can't.
pub fn named(s: &Setup, raw: &str) -> Result<String, String> {
    let name = sites::clean(raw)?;
    if s.sites.contains_key(&name) {
        return Ok(name);
    }
    if let Some(why) = sites::refusal(&name) {
        return Err(why);
    }
    // Only what a route already carries stops a block.
    if let Some(why) = Answered::new(s, None).why(&name, BLOCK) {
        return Err(format!("{why}, so it can't have another route. Take it out there first"));
    }
    if s.sites.len() >= sites::MAX { Err("A profile holds up to 5,000 websites".into()) } else { Ok(name) }
}

impl Ui {
    /// Website `name` goes through route `id` in the profile being viewed; none = with the app that opens it.
    pub fn set_site(&self, name: &str, id: Option<&str>) {
        let (name, id) = (name.to_string(), id.map(str::to_string));
        self.edit_routes(move |mut p: Profile| {
            match &id {
                Some(id) => p.sites.insert(name.clone(), id.clone()),
                None => p.sites.shift_remove(&name),
            };
            p
        });
    }
}
