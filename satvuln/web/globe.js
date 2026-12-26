/* Decorative orthographic projection. No live telemetry or external map requests. */
function drawOrbit(canvas) {
  const g=canvas.getContext('2d'), scale=Math.min(window.devicePixelRatio||1,2);
  canvas.width=700*scale; canvas.height=270*scale;
  g.scale(scale,scale);
  let seed=2914;
  const rand=()=>((seed=(seed*16807)%2147483647)/2147483647);
  const tau=2*Math.PI, d=tau/360;
  function gradient(x,y,r,stops) {
    const grad=g.createRadialGradient(x,y,0,x,y,r);
    stops.forEach(([t,c])=>grad.addColorStop(t,c));
    return grad;
  }
  function dot(x,y,r,c) {
    g.fillStyle=c; g.beginPath(); g.arc(x,y,r,0,tau); g.fill();
  }
  function line(points,c,w=1) {
    g.beginPath(); points.forEach(([x,y],i)=>i?g.lineTo(x,y):g.moveTo(x,y));
    g.lineWidth=w; g.strokeStyle=c; g.stroke();
  }
  function node(x,y) {
    dot(x,y,18,gradient(x,y,18,[[0,'#82ffffbf'],[.34,'#1cddd95a'],[1,'#24eed800']]));
    g.beginPath();g.arc(x,y,6,0,tau);g.lineWidth=1;g.strokeStyle='#8de6edab';g.stroke();
    dot(x,y,2.6,'#efffff');
  }
  for(let i=0;i<330;i++) dot(rand()*700,rand()*270,rand()*.85,'rgba(155,206,245,'+rand()*.85+')');
  for(const [x,y] of [[147,69],[262,29],[84,202],[580,160],[629,32],[664,224]]) {
    line([[x-4,y],[x+4,y]],'#82c9da80');line([[x,y-4],[x,y+4]],'#82c9da80');
  }
  const cx=390,cy=217,R=182;
  dot(cx,cy,295,gradient(cx,cy,295,[[0,'#125fa9'],[.6,'#12679999'],[.7,'#126caf35'],[1,'#135db000']]));
  const ring=(a,b,color,width,dash=[])=>{
    g.beginPath();g.ellipse(cx,cy-18,304,79,-.34,a,b);
    g.setLineDash(dash);g.strokeStyle=color;g.lineWidth=width;g.stroke();g.setLineDash([]);
  };
  ring(0,tau,'#4abbb598',1);
  g.save();g.translate(cx,cy);g.rotate(.21);
  g.shadowBlur=14;g.shadowColor='#20bfe9';
  dot(0,0,R,gradient(0,0,R,[[0,'#071321'],[.6,'#0b2336'],[.88,'#10395c'],[.978,'#175478'],[1,'#60d6e7']]));
  g.shadowBlur=0;
  const continents=[
    // Simplified coastlines around Europe, Africa and Asia, in longitude/latitude order.
    [[-17,15],[-17,24],[-8,32],[-5,36],[11,37],[13,33],[21,32],[24,33],[32,30],[42,12],[52,12],[48,3],[41,-4],[40,-14],[35,-21],[29,-33],[18,-35],[11,-17],[13,-6],[8,4],[0,5],[-9,5]],
    [[-9,37],[-10,43],[-2,44],[-5,49],[6,53],[13,54],[23,57],[30,60],[26,65],[18,57],[5,58],[12,65],[26,71],[43,68],[40,64],[57,69],[67,68],[70,73],[82,73],[99,78],[115,73],[133,73],[145,69],[164,70],[179,65],[163,56],[154,60],[143,51],[135,44],[128,41],[129,36],[127,35],[122,40],[119,37],[123,31],[119,25],[108,21],[107,17],[109,11],[104,8],[100,14],[104,2],[101,4],[96,17],[91,22],[86,20],[79,8],[76,9],[72,20],[67,24],[58,25],[53,28],[49,29],[57,22],[52,16],[44,13],[35,29],[33,35],[26,37],[24,41],[20,37],[17,42],[13,45],[17,39],[15,37],[10,44],[7,44],[1,41],[-2,37]],
    [[-6,50],[-5,55],[-7,58],[-3,59],[1,52]], [[-11,51],[-9,55],[-6,55],[-6,52]],
    [[44,-25],[44,-18],[50,-12],[49,-22]],[[80,10],[82,8],[81,5],[79,6]],
    [[95,6],[105,0],[106,-6],[102,-5]],[[106,-6],[117,-8],[114,-9],[106,-8]],
    [[108,1],[117,7],[119,0],[115,-4],[110,-3]],[[120,18],[124,17],[126,6],[122,10]],
    [[130,31],[140,41],[141,36],[135,33]],[[141,44],[145,45],[144,42],[141,42]],
    [[113,-22],[125,-14],[132,-12],[138,-16],[143,-11],[154,-25],[146,-37],[134,-32],[116,-35]]
  ];
  function inside(lon,lat,poly) {
    let land=false;
    for(let i=0,j=poly.length-1;i<poly.length;j=i++){
      const [a,b]=poly[i], [c,e]=poly[j];
      if((b>lat)!==(e>lat) && lon<(c-a)*(lat-b)/(e-b)+a) land=!land;
    }
    return land;
  }
  const tilt=21*d;
  function point(lon,lat) {
    const a=(lon-57)*d,b=lat*d, y=Math.sin(b),z=Math.cos(a)*Math.cos(b);
    return [R*Math.cos(b)*Math.sin(a),-R*(y*Math.cos(tilt)-z*Math.sin(tilt)),y*Math.sin(tilt)+z*Math.cos(tilt)];
  }
  for (let lon=-120;lon<240;lon+=15) {
    line(Array.from({length:181},(_,i)=>point(lon,i-90)).filter(p=>p[2]>0),'#57c4d032',.8);
  }
  for(let lat=-75;lat<=75;lat+=15){
    line(Array.from({length:361},(_,i)=>point(i-123,lat)).filter(p=>p[2]>0),'#57c4d032',.8);
  }
  for(let lat=-45;lat<80;lat+=1.2){
    for(let lon=-43;lon<177;lon+=1.24/Math.cos(lat*d)){
      const [x,y,z]=point(lon,lat);
      if(z<.03 || y>105 || !continents.some(p=>inside(lon,lat,p))) continue;
      const alpha=.42+rand()*.52;
      dot(x,y,(.61+.61*z)*(.86+rand()*.3),'rgba(88,224,224,'+alpha+')');
    }
  }
  for(const [a,b,c] of [[[2,48],[77,28],[4,-202]],[[77,28],[105,16],[105,-130]],[[2,48],[32,1],[-145,-44]],[[77,28],[32,1],[4,-113]],[[105,16],[122,40],[160,-89]]]){
    const start=point(...a), end=point(...b);
    g.beginPath();g.moveTo(...start.slice(0,2));g.quadraticCurveTo(...c,...end.slice(0,2));g.strokeStyle='#99fff4c9';g.lineWidth=1;g.stroke();
    node(start[0],start[1]);node(end[0],end[1]);
  }
  g.restore();
  ring(.3,Math.PI,'#7ffcf8ad',1.2);
  g.beginPath();g.ellipse(397,202,325,98,-.343,0,tau);
  g.strokeStyle='#93dffe70';g.lineWidth=1;g.setLineDash([3,6]);g.stroke();g.setLineDash([]);
  node(646,143);
  function satellite(x,y,rotation,zoom) {
    g.save();g.translate(x,y);g.rotate(rotation);g.scale(zoom,zoom);
    dot(0,0,61,gradient(0,0,61,[[0,'#25a8ff63'],[1,'#1683ed00']]));
    line([[-49,0],[49,0]],'#bde9fa',3);
    for(const sign of [-1,1]){
      g.save();g.scale(sign,1);g.transform(1,0,-.22,.98,0,0);
      g.fillStyle='#164966';g.fillRect(18,-10,37,20);
      for(let i=18;i<=55;i+=6) line([[i,-10],[i,10]],'#6fb5d6',.7);
      for(let i=-10;i<=10;i+=5) line([[18,i],[55,i]],'#6fb5d6',.7);
      g.strokeStyle='#a7e4ff';g.lineWidth=1.1;g.strokeRect(18,-10,37,20);g.restore();
    }
    g.fillStyle='#d3ecee';g.fillRect(-10,-12,20,24);
    g.fillStyle='#6597af';g.fillRect(3,-12,7,24);
    g.fillStyle='#29516f';g.fillRect(-8,-9,9,14);
    line([[0,12],[0,21]],'#dafffc',2);
    g.beginPath();g.arc(0,27,11,Math.PI,2*Math.PI);g.fillStyle='#aeecf1';g.fill();
    line([[0,27],[0,32]],'#edffff',1.3);
    line([[0,-12],[0,-22],[7,-22]],'#9bcbda',1.4);dot(7,-22,2,'#8ffff7');
    g.restore();
  }
  satellite(580,76,.56,.98);
  satellite(162,161,-.52,.56);
  const fade=g.createLinearGradient(0,175,0,270);
  fade.addColorStop(0,'#090f1700');fade.addColorStop(1,'#090f17');
  g.fillStyle=fade;g.fillRect(0,175,700,95);
}
