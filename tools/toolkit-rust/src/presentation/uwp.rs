//! Presentation of UWP previews. The native core still verifies every mutation.
use crate::windows::uwp::{Comparison,Preview};
use serde::Serialize;

#[derive(Serialize)]
pub struct Row{
    pub key:String,
    pub target_sid:String,
    pub name:String,
    pub detail:String,
    pub badge:String,
    pub tone:&'static str,
    pub selectable:bool,
    pub remove_cached:bool,
    pub remove_current:bool,
}
fn first<'a>(values:&[&'a str])->&'a str{
    values.iter().copied().find(|value|!value.is_empty()).unwrap_or_default()
}
impl From<Preview> for Row{
    fn from(row:Preview)->Self{
        let id=&row.identity;
        let package=first(&[&id.package_family_name,&id.app_container_name,&id.package_full_name]);
        let sid=first(&[&row.target_sid,&id.observed_sid]);
        let name=first(&[&id.display_name,package,sid,"無法辨識"]).to_owned();
        let observation=if id.observation_only{"僅比對，不直接還原"}else{""};
        let detail=[package,sid,observation].into_iter().filter(|value|!value.is_empty()).collect::<Vec<_>>().join(" · ");
        let (badge,tone)=match row.status.as_str(){
            "available"=>("可還原","cache"),"existing"=>("已存在","same"),
            "missing"=>("未安裝／無法比對","missing"),"observation"=>("僅比對","missing"),
            "cache"=>("暫存","cache"),"current"=>("目前","current"),"same"=>("一致","same"),
            other=>(other,"missing"),
        };
        Self{
            badge:badge.to_owned(),tone,name,detail,
            selectable:row.status=="available",
            remove_cached:matches!(row.status.as_str(),"cache"|"same"),
            remove_current:matches!(row.status.as_str(),"current"|"same"),
            key:row.key,target_sid:row.target_sid,
        }
    }
}
#[derive(Serialize)]
pub struct PreviewView{
    pub rows:Vec<Row>,
    pub hint:String,
    pub count:String,
    pub empty:&'static str,
    pub can_select:bool,
}
impl PreviewView{
    pub fn comparison(comparison:Comparison)->Self{
        let mut counts=[0;3];
        for row in &comparison.rows{
            match row.status.as_str(){"cache"=>counts[0]+=1,"current"=>counts[1]+=1,"same"=>counts[2]+=1,_=>{}}
        }
        Self{
            rows:comparison.rows.into_iter().map(Row::from).collect(),
            hint:comparison.warning.unwrap_or_default(),
            count:format!("暫存 {}／目前 {}／一致 {}",counts[0],counts[1],counts[2]),
            empty:"沒有暫存或目前豁免。",can_select:false,
        }
    }
    pub fn restore(rows:Vec<Preview>)->Self{
        Self{
            count:format!("已選 {} / {}",rows.iter().filter(|row|row.status=="available").count(),rows.len()),
            rows:rows.into_iter().map(Row::from).collect(),
            hint:"還原模式：只能選擇目前已安裝且尚未豁免的 App。".into(),
            empty:"沒有可列出的備份項目。",can_select:true,
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::windows::uwp::Identity;
    fn row(status:&str)->Preview{
        Preview{identity:Identity::default(),key:"key".into(),target_sid:String::new(),status:status.into()}
    }
    #[test]
    fn comparison_distinguishes_cached_current_and_both(){
        let view=PreviewView::comparison(Comparison{rows:["cache","current","same"].into_iter().map(row).collect(),warning:Some("warning".into())});
        assert_eq!(view.count,"暫存 1／目前 1／一致 1");
        assert_eq!(view.hint,"warning");
        assert!(!view.can_select);
        assert_eq!(view.rows.iter().map(|r|(r.remove_cached,r.remove_current)).collect::<Vec<_>>(),[(true,false),(false,true),(true,true)]);
    }
    #[test]
    fn restore_only_selects_available_and_shows_observation(){
        let mut observation=row("observation");
        observation.identity.observation_only=true;
        observation.identity.observed_sid="observed".into();
        let view=PreviewView::restore(vec![row("available"),row("existing"),observation]);
        assert!(view.can_select);
        assert_eq!(view.count,"已選 1 / 3");
        assert!(view.rows[0].selectable);
        assert!(!view.rows[1].selectable&&!view.rows[1].remove_current);
        assert!(!view.rows[2].selectable);
        assert_eq!(view.rows[2].detail,"observed · 僅比對，不直接還原");
    }
}
