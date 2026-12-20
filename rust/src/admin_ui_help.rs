use std::fmt::Write as _;

use axum::http::{header, HeaderMap};

use crate::web_routes::{escape_html, url_encode};

pub(crate) const ADMIN_LANG_COOKIE: &str = "humoco_admin_lang";

pub(crate) fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k.trim() == name && !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

pub(crate) fn explicit_lang_param(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("de") {
        Some("de")
    } else if trimmed.eq_ignore_ascii_case("en") {
        Some("en")
    } else {
        None
    }
}

/// Resolves the active Admin UI language (`true` = German, `false` = English).
/// Priority: explicit `?lang=de|en` -> `humoco_admin_lang` cookie -> `Accept-Language` -> EN.
pub(crate) fn resolve_admin_lang(query_lang: Option<&str>, headers: &HeaderMap) -> bool {
    if let Some(code) = query_lang.and_then(explicit_lang_param) {
        return code == "de";
    }
    if let Some(cookie) = extract_cookie_value(headers, ADMIN_LANG_COOKIE) {
        if let Some(code) = explicit_lang_param(&cookie) {
            return code == "de";
        }
    }
    crate::web_routes::prefer_german(None, headers)
}

#[inline]
pub(crate) fn t<'a>(is_de: bool, de: &'a str, en: &'a str) -> &'a str {
    if is_de {
        de
    } else {
        en
    }
}

/// Renders a compact `?` help button positioned outside `<label>` elements.
/// Uses `data-tip` exclusively (never `title`) so native browser tooltips never overlap.
pub(crate) fn help_icon(is_de: bool, de: &str, en: &str) -> String {
    let aria = t(is_de, "Hilfe anzeigen", "Show help");
    let tip = t(is_de, de, en);
    format!(
        r#"<button type="button" class="help-btn" aria-label="{aria}" aria-expanded="false" data-tip="{tip}">?</button>"#,
        aria = escape_html(aria),
        tip = escape_html(tip),
    )
}

/// Renders a leading-space `data-tip="..."` attribute for buttons, badges, and table headers.
pub(crate) fn tip_attr(is_de: bool, de: &str, en: &str) -> String {
    format!(r#" data-tip="{}""#, escape_html(t(is_de, de, en)))
}

/// Renders a compact `DE | EN` switcher that preserves the current tab and filter parameters.
pub(crate) fn render_lang_switch(
    admin_base: &str,
    preserved_params: &[(&str, &str)],
    is_de: bool,
) -> String {
    let mut base_qs = String::new();
    for (k, v) in preserved_params {
        if *k == "lang" || v.is_empty() {
            continue;
        }
        if !base_qs.is_empty() {
            base_qs.push('&');
        }
        let _ = write!(base_qs, "{}={}", url_encode(k), url_encode(v));
    }
    let sep = if base_qs.is_empty() { "" } else { "&amp;" };
    let base_qs_esc = escape_html(&base_qs);
    let admin_base_esc = escape_html(admin_base);
    let de_cls = if is_de { "active" } else { "" };
    let en_cls = if is_de { "" } else { "active" };
    let aria = t(is_de, "Sprache wechseln", "Switch language");
    format!(
        r#"<nav class="lang-switch" aria-label="{aria}"><a class="{de_cls}" href="{admin_base_esc}?{base_qs_esc}{sep}lang=de">DE</a><span class="muted" aria-hidden="true">|</span><a class="{en_cls}" href="{admin_base_esc}?{base_qs_esc}{sep}lang=en">EN</a></nav>"#
    )
}

/// Pure vanilla JS implementing one unified, viewport-clamped, CSP-safe tooltip system.
/// Must be embedded inside the existing `<script nonce="{nonce}">` block.
pub(crate) fn tooltip_js() -> &'static str {
    r#"
          // Unified help popover & hover tooltip system (strictly textContent, zero innerHTML)
          var tipEl=document.createElement('div');
          tipEl.id='admTip';
          tipEl.setAttribute('role','tooltip');
          tipEl.hidden=true;
          document.body.appendChild(tipEl);
          var tipTimer=null,tipTarget=null,tipPinned=false;
          function clearTipTimer(){if(tipTimer){clearTimeout(tipTimer);tipTimer=null;}}
          function hideTip(force){
            clearTipTimer();
            if(tipPinned&&!force)return;
            if(tipTarget&&tipTarget.classList&&tipTarget.classList.contains('help-btn')){
              tipTarget.setAttribute('aria-expanded','false');
            }
            tipEl.hidden=true;tipTarget=null;tipPinned=false;
          }
          function positionTip(el){
            var rect=el.getBoundingClientRect();
            tipEl.style.left='12px';tipEl.style.top='12px';
            tipEl.hidden=false;
            var tRect=tipEl.getBoundingClientRect();
            var top=rect.top-tRect.height-8;
            if(top<12)top=rect.bottom+8;
            var maxTop=Math.max(12,window.innerHeight-tRect.height-12);
            if(top>maxTop)top=maxTop;
            var left=rect.left+(rect.width/2)-(tRect.width/2);
            var maxLeft=Math.max(12,window.innerWidth-tRect.width-12);
            if(left<12)left=12;
            if(left>maxLeft)left=maxLeft;
            tipEl.style.top=Math.round(top)+'px';
            tipEl.style.left=Math.round(left)+'px';
          }
          function showTip(el,pin){
            var txt=el.getAttribute('data-tip');
            if(!txt)return;
            if(tipTarget&&tipTarget!==el&&tipTarget.classList&&tipTarget.classList.contains('help-btn')){
              tipTarget.setAttribute('aria-expanded','false');
            }
            tipTarget=el;tipPinned=!!pin;
            tipEl.textContent=txt;
            if(el.classList&&el.classList.contains('help-btn')){
              el.setAttribute('aria-expanded',pin?'true':'false');
            }
            positionTip(el);
          }
          function findTipEl(node){
            return (node&&node.closest)?node.closest('[data-tip]'):null;
          }
          document.addEventListener('mouseover',function(ev){
            var el=findTipEl(ev.target);
            if(!el||tipPinned)return;
            if(el===tipTarget&&!tipEl.hidden)return;
            clearTipTimer();
            var delay=(el.classList&&el.classList.contains('help-btn'))?280:420;
            tipTimer=setTimeout(function(){showTip(el,false);},delay);
          });
          document.addEventListener('mouseout',function(ev){
            var el=findTipEl(ev.target);
            if(!el||tipPinned)return;
            var rel=ev.relatedTarget;
            if(rel&&el.contains(rel))return;
            hideTip(false);
          });
          document.addEventListener('focusin',function(ev){
            var el=findTipEl(ev.target);
            if(!el||!el.classList||!el.classList.contains('help-btn'))return;
            if(tipPinned&&tipTarget!==el)return;
            clearTipTimer();showTip(el,false);
          });
          document.addEventListener('focusout',function(ev){
            var el=findTipEl(ev.target);
            if(!el||tipPinned)return;
            hideTip(false);
          });
          document.addEventListener('click',function(ev){
            var el=findTipEl(ev.target);
            if(el&&el.classList&&el.classList.contains('help-btn')){
              ev.preventDefault();ev.stopPropagation();
              if(tipPinned&&tipTarget===el){hideTip(true);}
              else{clearTipTimer();showTip(el,true);}
              return;
            }
            hideTip(true);
          });
          document.addEventListener('keydown',function(ev){
            if(ev.key==='Escape')hideTip(true);
          });
          window.addEventListener('scroll',function(){if(!tipEl.hidden)hideTip(true);},true);
          window.addEventListener('resize',function(){if(!tipEl.hidden)hideTip(true);});
"#
}
