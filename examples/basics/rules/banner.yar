// A rule file holds one or more rules. A rule may have several patterns: the patch writes at the matches
// of every pattern that is not `private`. The condition is kept, and `filesize` is the size of the area the
// patch searches.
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

// `private` marks a pattern that is checked but never written: here the version banner only gates the
// rule, and the patch writes at the two CDN hosts. `at`, `in` and `filesize` count from the start of the
// searched area, not of the file.
rule cdn_hosts
{
    strings:
        $context = "demo-app 1.0 (release)" private
        $eu = "eu.cdn.demo.example"
        $us = "us.cdn.demo.example"
    condition:
        $context and ($eu or $us)
}
