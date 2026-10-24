/** Minimal test-only Marionette client; never part of either extension. */
import net from "node:net";
export class Marionette{
  constructor(port){
    this.socket=net.createConnection({host:"127.0.0.1",port});this.buffer=Buffer.alloc(0);this.pending=new Map();this.sequence=0;
    this.ready=new Promise((resolve,reject)=>{this.handshake=resolve;this.socket.once("error",reject);});
    this.socket.on("data",chunk=>{this.buffer=Buffer.concat([this.buffer,chunk]);while(true){const colon=this.buffer.indexOf(58);if(colon<0)break;const length=Number(this.buffer.subarray(0,colon).toString());if(!Number.isInteger(length)||length>10_000_000){this.socket.destroy();break;}if(this.buffer.length<colon+1+length)break;const value=JSON.parse(this.buffer.subarray(colon+1,colon+1+length).toString());this.buffer=this.buffer.subarray(colon+1+length);if(!Array.isArray(value)){this.handshake(value);continue;}const waiter=this.pending.get(value[1]);if(waiter){this.pending.delete(value[1]);clearTimeout(waiter.timer);if(value[2])waiter.reject(new Error(JSON.stringify(value[2])));else waiter.resolve(value[3]);}}});
    this.socket.on("close",()=>{for(const p of this.pending.values()){clearTimeout(p.timer);p.reject(new Error("Marionette closed"));}this.pending.clear();});
  }
  async command(name,parameters={}){await this.ready;const id=++this.sequence;const bytes=Buffer.from(JSON.stringify([0,id,name,parameters]));return new Promise((resolve,reject)=>{this.pending.set(id,{resolve,reject,timer:setTimeout(()=>{this.pending.delete(id);reject(new Error(`Marionette timeout: ${name}`));},45000)});this.socket.write(Buffer.concat([Buffer.from(`${bytes.length}:`),bytes]));});}
  async execute(script,args=[]){const result=await this.command("WebDriver:ExecuteScript",{script,args,newSandbox:false,sandbox:"default",line:1,filename:"azrem-extension-acceptance",scriptTimeout:30000});return result&&Object.hasOwn(result,"value")?result.value:result;}
  close(){this.socket.end();}
}
