// Embedded TLD list (all ISO ccTLDs + common gTLDs). Not exhaustive on purpose: precision over recall.
const CC =
  'ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw';
const G =
  'com net org edu gov mil int info biz name pro mobi asia tel travel jobs aero coop museum xyz top online site club shop store app dev page cloud live link click space website tech fun icu vip work life world today news blog email digital host press services solutions support systems network agency center company group media one plus zone wiki win bid loan men date download stream review science party racing trade webcam cricket faith accountant gdn kim rest best cyber tokyo moscow london berlin paris nyc africa global ltd llc inc eth crypto onion ninja rocks guru expert city care codes software technology computer events social team tools run cam monster beauty hair skin cfd sbs autos boats homes motorcycles lat quest bond baby buzz cyou uno ooo red blue pink green black ink lgbt mom pics photos photo gallery art design studio games game casino bet poker sex porn adult xxx sexy dating';
export const TLDS: ReadonlySet<string> = new Set([...CC.split(' '), ...G.split(' ')]);

/** TLDs that collide with file extensions: a bare `name.<tld>` is treated as a file name, never a domain. */
export const FILE_EXT_TLDS: ReadonlySet<string> = new Set(
  'py sh md rs pl so cc ps pm ts js zip mov cs st sc ml mk app run bz sx ai cfg in it is do no as am my me to at by be es us lt id gs mp ms sb so tk ws ly'.split(' '),
);

/** TLDs trusted for hostnames found inside free text (comments, long strings) outside a URL. */
export const STRONG_TLDS: ReadonlySet<string> = new Set(
  'com net org edu gov info biz io ru cn su xyz top online site club shop store live link click space website tech icu vip work life world today news blog cloud host press digital pw tk ml ga cf gq cc co uk de fr nl ir kp ua by kz br in jp kr tw hk sg onion eth'.split(
    ' ',
  ),
);
