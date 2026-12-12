// A rule file holds one or more rules. Each rule has exactly one pattern; its condition is kept, and
// `filesize` is the size of the area the patch searches.
rule release_banner
{
    strings:
        $banner = "demo-app 1.0 (release)"
    condition:
        #banner == 1 and filesize < 1KB
}

rule debug_banner
{
    strings:
        $banner = "demo-app 1.0 (debug)"
    condition:
        #banner == 1
}
