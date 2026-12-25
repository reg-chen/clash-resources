//! Renderer-independent Log drawer geometry.
// All quantities here are physical pixels in desktop coordinates. Use a
// wider normal window when room exists, moving left only if needed to keep
// its right edge inside the current monitor's work area.
pub fn expansion_geometry(x:i32,outer:u32,desired:u32,left:i32,available:u32)->(i32,u32){
    let added=desired.min(available.saturating_sub(outer));
    if added==0{return (x,0);}
    let right=i64::from(left)+i64::from(available);
    let max_x=right-i64::from(outer)-i64::from(added);
    // Do not move right when a window is already straddling the left edge.
    let next=i64::from(x).min(max_x) as i32;
    (next,added)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn expands_right_and_stays_in_work_area(){
        assert_eq!(expansion_geometry(100,900,380,0,1920),(100,380));
        assert_eq!(expansion_geometry(640,900,380,0,1920),(640,380));
        assert_eq!(expansion_geometry(641,900,380,0,1920),(640,380));
        assert_eq!(expansion_geometry(800,900,380,0,1920),(640,380));
        assert_eq!(expansion_geometry(-50,900,380,0,1920),(-50,380));
        assert_eq!(expansion_geometry(-1500,900,380,-1920,1920),(-1500,380));
        assert_eq!(expansion_geometry(50,900,380,0,1000),(0,100));
        assert_eq!(expansion_geometry(0,900,380,0,900),(0,0));
    }
}
